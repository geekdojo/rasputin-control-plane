package main

import "github.com/shirou/gopsutil/v4/disk"

// diskFree is the agent's one free-space reading: the bytes free on the
// filesystem holding dir. The composition root hands it to the RAUC and
// OpenWrt update backends, whose downloads check it before any byte moves
// (geekdojo/geekdojo-brain#1008), and to the backup stager, whose staging and
// restores check it too.
func diskFree(dir string) (uint64, error) {
	du, err := disk.Usage(dir)
	if err != nil {
		return 0, err
	}
	return du.Free, nil
}
