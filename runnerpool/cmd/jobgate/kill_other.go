//go:build !linux

package main

import "errors"

// killAll is the Linux runner image's alone; anywhere else it refuses.
func killAll() error { return errors.New("jobgate: the kill runs only in the Linux runner image") }
