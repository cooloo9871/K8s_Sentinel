//go:build unix

package audit

import "syscall"

// volume is the room on the volume a directory is on.
func volume(dir string) (Space, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return Space{}, err
	}
	const readOnly = 1 // ST_RDONLY
	return Space{
		Free:     uint64(st.Bavail) * uint64(st.Bsize),
		Total:    uint64(st.Blocks) * uint64(st.Bsize),
		ReadOnly: st.Flags&readOnly != 0,
	}, nil
}
