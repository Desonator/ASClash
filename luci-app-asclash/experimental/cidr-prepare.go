// cidr-prepare reproduces the ipcidr extraction, IPv4 filtering and C-locale
// sort -u pipeline. It reads one text provider from stdin.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Preserve accepted zero padding and bare IPv4 addresses for byte parity.
var ipv4 = regexp.MustCompile(`^(0*([0-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])[.]){3}0*([0-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])(/0*([0-9]|[12][0-9]|3[0-2]))?$`)

const space = " \t\r\n\v\f"

func scanProvider(input io.Reader, emit func(string) error) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line = strings.Trim(line, space)
		line = strings.TrimLeft(strings.TrimPrefix(line, "-"), space)
		if end := strings.IndexAny(line, space); end >= 0 {
			line = line[:end]
		}
		if line == "" || strings.ContainsRune(line, ':') {
			continue
		}
		if err := emit(line); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func extractProvider(input io.Reader, output io.Writer) error {
	writer := bufio.NewWriter(output)
	if err := scanProvider(input, func(line string) error {
		_, err := writer.WriteString(line + "\n")
		return err
	}); err != nil {
		return err
	}
	return writer.Flush()
}

func prepare(input io.Reader, output io.Writer) error {
	seen := make(map[string]struct{})
	if err := scanProvider(input, func(line string) error {
		address, _, _ := strings.Cut(line, "|")
		if ipv4.MatchString(address) {
			seen[line] = struct{}{}
		}
		return nil
	}); err != nil {
		return err
	}
	rows := make([]string, 0, len(seen))
	for row := range seen {
		rows = append(rows, row)
	}
	sort.Strings(rows)
	writer := bufio.NewWriter(output)
	for _, row := range rows {
		if _, err := fmt.Fprintln(writer, row); err != nil {
			return err
		}
	}
	return writer.Flush()
}

func renderSet(w *bufio.Writer, path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fmt.Fprintf(w, "add set inet clash %s { type ipv4_addr; flags interval; auto-merge; }\n", name)
	scanner := bufio.NewScanner(f)
	rows := make([]string, 0, 500)
	writeRows := func() {
		fmt.Fprintf(w, "add element inet clash %s { %s }\n", name, strings.Join(rows, ", "))
		rows = rows[:0]
	}
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Trim(line, " \t") == "" {
			continue
		}
		rows = append(rows, line)
		if len(rows) == cap(rows) {
			writeRows()
		}
	}
	if len(rows) > 0 {
		writeRows()
	}
	return scanner.Err()
}

func renderGrouped(dir, tcpMark, udpMark string, output io.Writer) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(output)
	sets := make(map[string]string)
	for _, entry := range entries {
		key, found := strings.CutPrefix(entry.Name(), "fakeip_port_group_set_")
		key, valid := strings.CutSuffix(key, ".cidr")
		if !found || !valid {
			continue
		}
		stat, err := entry.Info()
		if err != nil {
			return err
		}
		if !stat.Mode().IsRegular() {
			return fmt.Errorf("CIDR artifact is not a regular file: %s", entry.Name())
		}
		if stat.Size() == 0 {
			continue
		}
		if len(key) < 12 {
			return fmt.Errorf("invalid CIDR set key: %s", key)
		}
		name := "fp_" + key[:12]
		if err := renderSet(w, filepath.Join(dir, entry.Name()), name); err != nil {
			return err
		}
		sets["set_"+key] = name
	}
	metadata, err := os.Open(filepath.Join(dir, "fakeip_port_groups"))
	if err != nil {
		return err
	}
	defer metadata.Close()
	scanner := bufio.NewScanner(metadata)
	for scanner.Scan() {
		row := scanner.Text()
		if row == "" {
			continue
		}
		fields := strings.SplitN(row, "|", 4)
		if len(fields) != 4 {
			return fmt.Errorf("invalid grouped metadata row: %q", row)
		}
		name := sets[fields[0]]
		if name == "" {
			continue
		}
		ports := fields[2]
		if strings.ContainsRune(ports, ',') {
			ports = "{ " + ports + " }"
		}
		for _, protocol := range []struct{ name, mark string }{{"tcp", tcpMark}, {"udp", udpMark}} {
			if (fields[1] == "tcp" || fields[1] == "udp") && fields[1] != protocol.name {
				continue
			}
			action := "reject"
			if fields[3] != "reject" {
				action = "meta mark set " + protocol.mark
			}
			fmt.Fprintf(w, "add rule inet clash CLASH_MARK ip daddr @%s %s dport %s counter %s\n", name, protocol.name, ports, action)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return w.Flush()
}

func run(args []string) error {
	if len(args) == 0 {
		return prepare(os.Stdin, os.Stdout)
	}
	if len(args) == 1 && args[0] == "extract-ipcidr" {
		return extractProvider(os.Stdin, os.Stdout)
	}
	if len(args) == 4 && args[0] == "render-grouped" {
		return renderGrouped(args[1], args[2], args[3], os.Stdout)
	}
	return fmt.Errorf("usage: cidr-prepare [extract-ipcidr | render-grouped DIRECTORY TCP_MARK UDP_MARK]")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
