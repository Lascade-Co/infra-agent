package inputs

import "golang.org/x/sys/unix"

// Even a volume with Driver=local can be a bind mount, NFS or CIFS.
// Resolve the entire suffix in one kernel operation from the trusted volume
// root. Do not fall back to openat on ENOSYS, EXDEV or sandbox denial.
func openVolume(root int, suffix string) (int, error) {
	return unix.Openat2(root, suffix, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
}
