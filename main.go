// Command analyze-tls-scanner reads config.yml and, for each job, fetches the
// prow job-history page and reports the most recent build.
package main

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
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
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", false, err
	}
	dest := filepath.Join(dir, path.Base(url))
	if _, err := os.Stat(dest); err == nil {
		return dest, true, nil
	}

	resp, err := client.Get(url)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", false, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	// A build that never published the artefact still answers 200, with the
	// GCS browser's HTML directory listing instead of the file. Without this
	// check that page would be cached under the artefact's name.
	if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(ct, "text/html") {
		return "", false, errNotFound
	}

	// Write to a temporary file first so an interrupted run does not leave a
	// truncated artefact behind that the next run would treat as complete.
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return "", false, err
	}
	defer os.Remove(tmp.Name())

	if _, err := io.Copy(tmp, resp.Body); err != nil {
		tmp.Close()
		return "", false, err
	}
	if err := tmp.Close(); err != nil {
		return "", false, err
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return "", false, err
	}
	return dest, false, nil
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
			summary: "fetch the latest build of each job and download its artefact",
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
	outDir := fs.String("out", "artefacts", "directory holding the per-build artefact folders")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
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

func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	outDir := fs.String("out", "artefacts", "directory holding the per-build artefact folders")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: check [-out dir] <build id>")
	}
	buildID := fs.Arg(0)

	junitPath := filepath.Join(*outDir, buildID, "junit_tls_scan.xml")
	data, err := os.ReadFile(junitPath)
	if err != nil {
		return fmt.Errorf("%w (run 'download' first?)", err)
	}
	var suite TestSuite
	if err := xml.Unmarshal(data, &suite); err != nil {
		return fmt.Errorf("parsing %s: %w", junitPath, err)
	}

	failed := 0
	for _, tc := range suite.TestCases {
		if len(tc.Failures) == 0 {
			continue
		}
		failed++

		fmt.Printf("%s\n", tc.Name)
		fmt.Printf("  classname: %s\n", tc.ClassName)
		for _, f := range tc.Failures {
			fmt.Printf("  failure:   %s (%s)\n", f.Message, f.Type)
			for _, line := range strings.Split(strings.TrimSpace(f.Text), "\n") {
				fmt.Printf("    %s\n", strings.TrimSpace(line))
			}
		}
		fmt.Println()
	}

	fmt.Printf("%d of %d test cases failed\n", failed, len(suite.TestCases))
	return nil
}
