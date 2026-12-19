package modelid

import (
	"regexp"
	"strings"
)

const Directory = "/etc/en-horatius/models"

var file = regexp.MustCompile(`^ml-horatius-v([2-9]|[1-9][0-9]+)([_.-][a-z0-9]+)*\.json$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func Filename(name string) bool { return len(name) <= 80 && file.MatchString(name) }

func Valid(version string) bool {
	name, pin, _ := strings.Cut(version, "@")
	return version == "v1" || version == "v2" || Filename(name) && digest.MatchString(pin)
}
