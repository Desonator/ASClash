//go:build listparser && !linux

package main

import "errors"

func runCoreIPv4Listeners(_ []string) error {
	return errors.New("core IPv4 listener inspection requires Linux")
}
