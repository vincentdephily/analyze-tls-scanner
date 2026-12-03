// Command analyze-tls-scanner reads config.yml and, for each job, fetches the
// prow job-history page and reports the most recent build.
package main

import (
	"cmp"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type Job struct {
	Name     string `yaml:"-"` // the key this job is listed under in the config
	History  string `yaml:"history"`
	Artefact string `yaml:"artefact"`
}

type Config struct {
	Jobs JobList `yaml:"jobs"`
	// Status describes known-bad components, keyed by classname. Entries may
	// be empty: the key alone records that the component is known to fail.
	Status map[string]Status `yaml:"status"`
}

// Status is what we know about one failing component.
type Status struct {
	Links []string `yaml:"links"`
}

// JobList is a `name: {job}` mapping, kept in the order the config lists it.
type JobList []Job

func (jl *JobList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: jobs must be a mapping of name to job", node.Line)
	}
	// A mapping node holds alternating key and value nodes.
	for i := 0; i < len(node.Content); i += 2 {
		var job Job
		if err := node.Content[i+1].Decode(&job); err != nil {
			return err
		}
		job.Name = node.Content[i].Value
		*jl = append(*jl, job)
	}
	return nil
}

// Build is one entry of the `allBuilds` array embedded in a job-history page.
type Build struct {
	SpyglassLink string    `json:"SpyglassLink"`
	ID           string    `json:"ID"`
	Started      time.Time `json:"Started"`
	Duration     int64     `json:"Duration"`
	Result       string    `json:"Result"`
}

// The history page declares `var allBuilds = [ ... ];` on a single line.
var allBuildsRe = regexp.MustCompile(`var allBuilds\s*=\s*(\[.*?\]);`)

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if len(cfg.Jobs) == 0 {
		return nil, fmt.Errorf("no jobs defined in %s", path)
	}
	return &cfg, nil
}

func fetchBuilds(client *http.Client, historyURL string) ([]Build, error) {
	resp, err := client.Get(historyURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", historyURL, resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	m := allBuildsRe.FindSubmatch(body)
	if m == nil {
		return nil, fmt.Errorf("no allBuilds array found in %s", historyURL)
	}
	var builds []Build
	if err := json.Unmarshal(m[1], &builds); err != nil {
		return nil, fmt.Errorf("parsing allBuilds: %w", err)
	}
	return builds, nil
}

// errNotFound reports an artefact the build never published. Older or broken
// builds routinely lack one, so it is not treated as a failure of the run.
var errNotFound = errors.New("not published")

// download fetches url into dir, named after the last path element of url.
// It returns the file path, and whether the file was already present.
func download(client *http.Client, url, dir string) (string, bool, error) {
	dest := filepath.Join(dir, path.Base(url))
	cached, err := fetch(client, url, dest, true)
	return dest, cached, err
}

// fetch downloads url to dest, creating its parent directory. It reports
// whether the file was already present, in which case nothing is fetched.
//
// guardHTML turns an HTML response into errNotFound, for the GCS browser URLs
// that answer a missing file with a directory listing. It must be off for
// listings that name the file explicitly, since some artefacts really are HTML.
func fetch(client *http.Client, url, dest string, guardHTML bool) (bool, error) {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}
	if _, err := os.Stat(dest); err == nil {
		return true, nil
	}

	resp, err := client.Get(url)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	// A build that never published the artefact still answers 200, with the
	// GCS browser's HTML directory listing instead of the file. Without this
	// check that page would be cached under the artefact's name.
	if guardHTML && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		return false, errNotFound
	}

	// Write to a temporary file first so an interrupted run does not leave a
	// truncated artefact behind that the next run would treat as complete.
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())

	if _, err := io.Copy(tmp, resp.Body); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return false, os.Rename(tmp.Name(), dest)
}

// Object is one file of a build, as named by the GCS listing API.
type Object struct {
	Name string `json:"name"` // full object name, including the run prefix
	Size int64  `json:"size,string"`
}

// URL is where the object itself is served from.
func (o Object) URL(bucket string) string {
	u := url.URL{Scheme: "https", Host: "storage.googleapis.com", Path: "/" + bucket + "/" + o.Name}
	return u.String()
}

// runPrefix locates one build of a job in GCS, deriving the bucket and object
// prefix from the job-history URL:
//
//	https://prow.ci.openshift.org/job-history/gs/<bucket>/<path>
//
// yields bucket, and "<path>/<id>/" as the prefix holding that build's files.
func runPrefix(historyURL, id string) (bucket, prefix string, err error) {
	const marker = "/job-history/gs/"
	i := strings.Index(historyURL, marker)
	if i < 0 {
		return "", "", fmt.Errorf("cannot read a bucket from history URL %s", historyURL)
	}
	bucket, jobPath, ok := strings.Cut(strings.Trim(historyURL[i+len(marker):], "/"), "/")
	if !ok || bucket == "" || jobPath == "" {
		return "", "", fmt.Errorf("cannot read a bucket and path from history URL %s", historyURL)
	}
	return bucket, jobPath + "/" + id + "/", nil
}

// listObjects returns every object under prefix, following the API's paging.
// An empty result means the build published nothing there, not an error.
func listObjects(client *http.Client, bucket, prefix string) ([]Object, error) {
	var objects []Object
	endpoint := "https://storage.googleapis.com/storage/v1/b/" + url.PathEscape(bucket) + "/o"
	token := ""
	for {
		q := url.Values{
			"prefix": {prefix},
			// Only the two fields we use; the full listing is far larger.
			"fields":     {"items(name,size),nextPageToken"},
			"maxResults": {"1000"},
		}
		if token != "" {
			q.Set("pageToken", token)
		}
		listURL := endpoint + "?" + q.Encode()

		resp, err := client.Get(listURL)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET %s: %s", listURL, resp.Status)
		}

		var page struct {
			Items         []Object `json:"items"`
			NextPageToken string   `json:"nextPageToken"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("parsing listing of %s: %w", prefix, err)
		}
		objects = append(objects, page.Items...)

		if page.NextPageToken == "" {
			return objects, nil
		}
		token = page.NextPageToken
	}
}

// relPath is the path of an object below its run prefix, vetted for writing
// under a local directory. Object names come from the server, so a name that
// would climb out of the output directory is rejected rather than cleaned.
func relPath(name, prefix string) (string, error) {
	rel := strings.TrimPrefix(name, prefix)
	if rel == "" || strings.HasSuffix(rel, "/") {
		// A directory placeholder, with no content to write.
		return "", nil
	}
	if rel == name {
		return "", fmt.Errorf("object %q is not under %q", name, prefix)
	}
	if path.IsAbs(rel) || path.Clean(rel) != rel || strings.HasPrefix(rel, "../") {
		return "", fmt.Errorf("unsafe object name %q", name)
	}
	return rel, nil
}

// TestSuite is the subset of a junit_tls_scan.xml that `check` looks at.
type TestSuite struct {
	Name      string     `xml:"name,attr"`
	Timestamp string     `xml:"timestamp,attr"`
	Tests     int        `xml:"tests,attr"`
	Failures  int        `xml:"failures,attr"`
	Skipped   int        `xml:"skipped,attr"`
	TestCases []TestCase `xml:"testcase"`
}

// Results is the subset of a scanner results.json that `download` summarises.
type Results struct {
	IPResults []struct {
		PortResults []struct {
			Status string `json:"status"`
		} `json:"port_results"`
	} `json:"ip_results"`
}

type TestCase struct {
	Name      string    `xml:"name,attr"`
	ClassName string    `xml:"classname,attr"`
	Failures  []Failure `xml:"failure"`
}

type Failure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Text    string `xml:",chardata"`
}

// artefactFiles are downloaded from each job's artefact base URL.
var artefactFiles = []string{"results.json", "junit_tls_scan.xml"}

// summarise returns a one-line description of a downloaded artefact.
func summarise(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	switch filepath.Base(path) {
	case "junit_tls_scan.xml":
		var suite TestSuite
		if err := xml.Unmarshal(data, &suite); err != nil {
			return "", fmt.Errorf("parsing %s: %w", path, err)
		}
		return fmt.Sprintf("tests=%d failures=%d skipped=%d",
			suite.Tests, suite.Failures, suite.Skipped), nil

	case "results.json":
		var results Results
		if err := json.Unmarshal(data, &results); err != nil {
			return "", fmt.Errorf("parsing %s: %w", path, err)
		}
		counts := map[string]int{}
		for _, ipr := range results.IPResults {
			for _, pr := range ipr.PortResults {
				counts[pr.Status]++
			}
		}
		statuses := slices.Sorted(maps.Keys(counts))
		// Most frequent first, ties broken alphabetically by the sort above.
		//slices.SortStableFunc(statuses, func(a, b string) int {
		//	return counts[b] - counts[a]
		//})
		parts := make([]string, 0, len(statuses))
		for _, s := range statuses {
			parts = append(parts, fmt.Sprintf("%s=%d", s, counts[s]))
		}
		return strings.Join(parts, " "), nil
	}

	return "", nil
}

// A command is one subcommand of this tool, invoked as `analyze-tls-scanner <name>`.
type command struct {
	name    string
	summary string
	run     func(args []string) error
}

func commands() []command {
	return []command{
		{
			name:    "download",
			summary: "download each job's artefacts, or every file of one run id",
			run:     runDownload,
		},
		{
			name:    "check",
			summary: "report the failing test cases of a downloaded build",
			run:     runCheck,
		},
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "usage: %s <command> [flags]\n\ncommands:\n", filepath.Base(os.Args[0]))
	for _, c := range commands() {
		fmt.Fprintf(os.Stderr, "  %-10s %s\n", c.name, c.summary)
	}
	fmt.Fprintf(os.Stderr, "\nRun '%s <command> -h' for the flags of a command.\n", filepath.Base(os.Args[0]))
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	name := os.Args[1]
	for _, c := range commands() {
		if c.name == name {
			if err := c.run(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	fmt.Fprintf(os.Stderr, "unknown command %q\n\n", name)
	usage()
	os.Exit(2)
}

func runDownload(args []string) error {
	fs := flag.NewFlagSet("download", flag.ExitOnError)
	configPath := fs.String("config", "config.yml", "path to the config file")
	outDir := fs.String("out", "", `output directory (default "results", or "artefacts" with a run id)`)
	maxSize := fs.Int64("max-size", 50, "with a run id, skip files larger than this many MiB (0 for no limit)")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `usage: download [flags] [run id]

Without a run id, fetch the latest builds of every job in the config and
download the scanner artefacts of each into results/<build id>/.

With a run id, mirror every file that run published into artefacts/<run id>/,
keeping the layout they have in GCS.

flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return fmt.Errorf("download takes at most one run id, got %d arguments", fs.NArg())
	}
	runID := fs.Arg(0)
	if *outDir == "" {
		// A run id pulls down the whole run, so it gets its own directory
		// rather than mixing into the curated per-build folders.
		*outDir = "results"
		if runID != "" {
			*outDir = "artefacts"
		}
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}

	if runID != "" {
		return downloadRun(cfg, runID, *outDir, *maxSize<<20)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	failed := false

	for _, job := range cfg.Jobs {
		name := job.Name
		builds, err := fetchBuilds(client, job.History)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			failed = true
			continue
		}
		fmt.Printf("%s (%d builds)\n", name, len(builds))
		if job.Artefact == "" {
			fmt.Println()
			continue
		}

		// The history page lists builds newest first; keep that order.
		for _, build := range builds {
			fmt.Printf("  %s  %s  %s", build.ID, build.Started.Format(time.RFC3339), build.Result)

			base := strings.ReplaceAll(job.Artefact, "{id}", build.ID)
			if !strings.HasSuffix(base, "/") {
				base += "/"
			}
			for _, file := range artefactFiles {
				dest, _, err := download(client, base+file, filepath.Join(*outDir, build.ID))
				if errors.Is(err, errNotFound) {
					fmt.Printf("    %-18s %v\n", file, err)
					continue
				}
				if err != nil {
					fmt.Fprintf(os.Stderr, "%s %s: %v\n", name, build.ID, err)
					failed = true
					continue
				}

				summary, err := summarise(dest)
				if err != nil {
					fmt.Fprintf(os.Stderr, "%s %s: %v\n", name, build.ID, err)
					failed = true
					continue
				}
				fmt.Printf(" %s", summary)
			}
			fmt.Printf("\n")
		}
		fmt.Println()
	}

	if failed {
		return fmt.Errorf("one or more jobs failed")
	}
	return nil
}

// downloadWorkers bounds how many files are fetched at once, and so how hard
// this leans on the public GCS endpoint.
const downloadWorkers = 8

// downloadRun mirrors every file one build published into outDir/<runID>,
// keeping the layout GCS holds them in. maxSize, in bytes, leaves anything
// bigger behind: a run's must-gather tarball alone can run to hundreds of MiB.
func downloadRun(cfg *Config, runID, outDir string, maxSize int64) error {
	// Whole artefacts are far bigger than the two files the default mode
	// fetches, so they need more than that mode's 30 second budget.
	client := &http.Client{Timeout: 10 * time.Minute}

	// The id alone does not say which job ran it, so ask each in turn.
	var (
		objects []Object
		bucket  string
		prefix  string
		job     string
	)
	for _, j := range cfg.Jobs {
		b, p, err := runPrefix(j.History, runID)
		if err != nil {
			return err
		}
		objs, err := listObjects(client, b, p)
		if err != nil {
			return err
		}
		if len(objs) > 0 {
			objects, bucket, prefix, job = objs, b, p, j.Name
			break
		}
	}
	if len(objects) == 0 {
		return fmt.Errorf("no files published under run id %s by any job in the config", runID)
	}

	var total int64
	for _, o := range objects {
		total += o.Size
	}
	dir := filepath.Join(outDir, runID)
	fmt.Printf("%s %s: %d files, %s -> %s\n\n", job, runID, len(objects), humanSize(total), dir)

	// Largest first: the files worth skipping show up before a long tail of
	// small ones, so an interrupted run is easy to read.
	objects = slices.SortedFunc(slices.Values(objects), func(a, b Object) int {
		return cmp.Compare(b.Size, a.Size)
	})

	// A run holds thousands of small files, so fetching them one at a time is
	// all round trip. A few workers take the same listing in parallel; they
	// share the counters and stdout, hence the lock.
	var (
		mu                   sync.Mutex
		got, cached, skipped int
		gotBytes             int64
		failed               bool
	)
	queue := make(chan Object)
	var wg sync.WaitGroup
	for range downloadWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for obj := range queue {
				rel, err := relPath(obj.Name, prefix)
				if err != nil {
					mu.Lock()
					fmt.Fprintf(os.Stderr, "%s: %v\n", runID, err)
					failed = true
					mu.Unlock()
					continue
				}
				if rel == "" {
					continue
				}
				if maxSize > 0 && obj.Size > maxSize {
					mu.Lock()
					fmt.Printf("  skip %9s  %s\n", humanSize(obj.Size), rel)
					skipped++
					mu.Unlock()
					continue
				}

				dest := filepath.Join(dir, filepath.FromSlash(rel))
				// The listing names the file, so HTML here is a real artefact.
				wasCached, err := fetch(client, obj.URL(bucket), dest, false)

				mu.Lock()
				switch {
				case err != nil:
					fmt.Fprintf(os.Stderr, "%s %s: %v\n", runID, rel, err)
					failed = true
				case wasCached:
					cached++
				default:
					fmt.Printf("  %14s  %s\n", humanSize(obj.Size), rel)
					got++
					gotBytes += obj.Size
				}
				mu.Unlock()
			}
		}()
	}
	for _, obj := range objects {
		queue <- obj
	}
	close(queue)
	wg.Wait()

	fmt.Printf("\n%d downloaded (%s), %d already present", got, humanSize(gotBytes), cached)
	if maxSize > 0 {
		fmt.Printf(", %d skipped over %s", skipped, humanSize(maxSize))
	}
	fmt.Println()
	if failed {
		return fmt.Errorf("one or more files failed")
	}
	return nil
}

// humanSize renders a byte count in the largest unit that keeps it under 1024.
func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	configPath := fs.String("config", "config.yml", "path to the config file")
	outDir := fs.String("out", "results", "directory holding the per-build artefact folders")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: check [-config file] [-out dir] <build id>")
	}
	buildID := fs.Arg(0)

	// The config only annotates the report, so a broken one is not fatal here.
	status := map[string]Status{}
	haveConfig := false
	if cfg, err := loadConfig(*configPath); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v (reporting without known-issue links)\n\n", err)
	} else {
		haveConfig = true
		// Some keys still carry the workload type; match on the short form.
		for class, st := range cfg.Status {
			status[shortClassName(class)] = st
		}
	}

	junitPath := filepath.Join(*outDir, buildID, "junit_tls_scan.xml")
	data, err := os.ReadFile(junitPath)
	if err != nil {
		return fmt.Errorf("%w (run 'download' first?)", err)
	}
	var suite TestSuite
	if err := xml.Unmarshal(data, &suite); err != nil {
		return fmt.Errorf("parsing %s: %w", junitPath, err)
	}

	// Group the failing cases by classname, alphabetically.
	var classes []string
	byClass := map[string][]TestCase{}
	failed := 0
	for _, tc := range suite.TestCases {
		if len(tc.Failures) == 0 {
			continue
		}
		failed++
		class := shortClassName(tc.ClassName)
		if _, seen := byClass[class]; !seen {
			classes = append(classes, class)
		}
		byClass[class] = append(byClass[class], tc)
	}
	slices.Sort(classes)

	for _, class := range classes {
		st, tracked := status[class]
		// Teal for a component with a known issue to point at, orange for one
		// the config lists without a ticket, red for one it does not list at
		// all. Without a config we cannot tell tracked from untracked.
		color := orange
		switch {
		case len(st.Links) > 0:
			color = teal
		case haveConfig && !tracked:
			color = red
		}
		fmt.Println(colorize(color, class))
		for _, link := range st.Links {
			fmt.Printf("  %s\n", link)
		}
		for _, tc := range byClass[class] {
			port, tags, desc := splitTestName(tc.Name)
			pdt := fmt.Sprintf("%s %s%s", port, desc, tags)
			for _, f := range tc.Failures {
				fmt.Printf("  %s, %s (%s)\n", pdt, f.Message, f.Type)
				prevline := ""
				for _, line := range strings.Split(strings.TrimSpace(f.Text), "\n") {
					line = strings.Split(line, ": ")[1]
					if line != prevline {
						fmt.Printf("    %s\n", strings.TrimSpace(line))
					}
					prevline = line
				}
			}
		}
		fmt.Println()
	}

	// Config entries this build does not back up: either the component now
	// passes, or the build did not scan it at all.
	var stale []string
	for class := range status {
		if _, ok := byClass[class]; !ok {
			stale = append(stale, class)
		}
	}
	slices.Sort(stale)
	for _, class := range stale {
		fmt.Println()
		fmt.Println(colorize(green, class))
		for _, link := range status[class].Links {
			fmt.Printf("  link %s\n", link)
		}
	}

	fmt.Printf("\n%d of %d test cases failed, over %d components\n",
		failed, len(suite.TestCases), len(classes))
	return nil
}

// ANSI 256-colour escapes, blanked out when stdout is not a terminal so that
// piped or redirected output stays plain text.
const (
	teal   = "\x1b[38;5;37m"
	orange = "\x1b[38;5;208m"
	green  = "\x1b[38;5;34m"
	red    = "\x1b[38;5;196m"
	reset  = "\x1b[0m"
)

var isTerminal = func() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}()

func colorize(color, s string) string {
	if !isTerminal {
		return s
	}
	return color + s + reset
}

// shortClassName drops the workload type from a classname such as
//
//	openshift-dns/daemonset/dns-default
//
// leaving "openshift-dns/dns-default". Anything that does not have exactly
// three segments is returned unchanged.
func shortClassName(class string) string {
	parts := strings.Split(class, "/")
	if len(parts) != 3 {
		return class
	}
	return parts[0] + "/" + parts[2]
}

// splitTestName breaks a test case name such as
//
//	[sig-security] ns/openshift-multus deployment/multus-admission-controller port/6443 should be PQC ready
//
// into its port, its tags and the "should ..." description. The namespace and
// workload are left out: the classname this case is grouped under repeats them.
// Anything that does not follow that shape is returned as the description.
func splitTestName(name string) (port, tags, desc string) {
	i := strings.Index(name, " should ")
	if i < 0 {
		return "", "", name
	}
	desc = strings.TrimSpace(name[i:])

	for _, field := range strings.Fields(name[:i]) {
		switch {
		case strings.HasPrefix(field, "port/"):
			port = field
		case strings.HasPrefix(field, "["):
			// [sig-security] is on every case; only report the rest.
			if t := strings.ReplaceAll(field, "[sig-security]", ""); t != "" {
				tags = " " + t
			}
		}
	}
	return port, tags, desc
}
