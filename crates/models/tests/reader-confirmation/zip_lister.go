// Lists a zip file as Go's archive/zip reads it: each entry's name and the
// offset of its data. Reader confirmation of P011 amendment MF1-A (QA host).
package main

import (
	"archive/zip"
	"fmt"
	"os"
)

func main() {
	for _, path := range os.Args[1:] {
		r, err := zip.OpenReader(path)
		if err != nil {
			fmt.Printf("%s: open error: %v\n", path, err)
			continue
		}
		for _, f := range r.File {
			off, err := f.DataOffset()
			fmt.Printf("%s: %q data_offset=%d err=%v\n", path, f.Name, off, err)
		}
		r.Close()
	}
}
