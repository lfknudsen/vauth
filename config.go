package main

import (
	"os"
	"path/filepath"
	"regexp"
)

var configFile = filepath.Join(execDir, ".vauth.txt")

var rxConfig = regexp.MustCompile(`recent=(\p{L}+)`)

func getRecentFile() string {
	contents, err := os.ReadFile(configFile)
	if err != nil {
		return ""
	}
	match := rxConfig.FindStringSubmatch(string(contents))
	if len(match) < 2 {
		return ""
	}
	return match[1]
}
