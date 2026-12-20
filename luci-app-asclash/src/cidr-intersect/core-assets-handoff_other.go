//go:build listparser && !linux

package main

import "errors"

func coreAssetHandoffIdentity(_, _, _ string, _ bool) (string, error) {
	return "", errors.New("asset handoff requires Linux")
}
