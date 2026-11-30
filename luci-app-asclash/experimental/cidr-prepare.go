// cidr-prepare reproduces the ipcidr extraction, IPv4 filtering and C-locale
// sort -u pipeline. It reads one text provider from stdin.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Preserve accepted zero padding and bare IPv4 addresses for byte parity.
var ipv4 = regexp.MustCompile(`^(0*([0-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])[.]){3}0*([0-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])(/0*([0-9]|[12][0-9]|3[0-2]))?$`)

const space = " \t\r\n\v\f"

func prepare(input io.Reader, output io.Writer) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	seen := make(map[string]struct{})
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line = strings.Trim(line, space)
		line = strings.TrimLeft(strings.TrimPrefix(line, "-"), space)
		if end := strings.IndexAny(line, space); end >= 0 {
			line = line[:end]
		}
		if strings.ContainsRune(line, ':') {
			continue
		}
		address, _, _ := strings.Cut(line, "|")
		if ipv4.MatchString(address) {
			seen[line] = struct{}{}
		}
	}
	if err := scanner.Err(); err != nil {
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

func main() {
	if err := prepare(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
