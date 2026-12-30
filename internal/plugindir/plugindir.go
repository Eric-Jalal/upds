// Package plugindir knows the shape of the place where Terraform and OpenTofu install a
// provider: below a plugin directory, under
//
//	<host>/<namespace>/<name>/<version>/<os>_<arch>/
//
// Everything below that directory is the provider's package.
package plugindir

import "strings"

// Places is how many directories lead from a plugin directory down to a provider's package.
const Places = 5

// Fits reports whether names, the directories from a plugin directory down, are the place of a
// provider's package as far as they go: a host, a namespace, a name, a version and a platform,
// at most these five. No names at all fit, and so does a host alone: this is a test of a
// beginning. Whether a whole place stands there is Fits with five names.
func Fits(names []string) bool {
	for i, name := range names {
		switch {
		case name == "":
			return false
		case i == 0 && !Host(name):
			return false
		case i == 3 && !Version(name):
			return false
		case i == 4 && !Platform(name):
			return false
		}
	}
	return len(names) <= Places
}

// Host reports whether a directory's name can be a registry's host: it has a dot in it and does
// not begin with one. A directory such as .terraform or .venv is no host.
func Host(name string) bool {
	return strings.Contains(name, ".") && name[0] != '.'
}

// Version reports whether a directory's name can be a version: it begins with a digit.
func Version(name string) bool {
	return name != "" && name[0] >= '0' && name[0] <= '9'
}

// Platform reports whether a directory's name can be a platform: an operating system and an
// architecture with one underscore between them, as in linux_amd64.
func Platform(name string) bool {
	return strings.Count(name, "_") == 1
}
