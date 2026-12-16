package system

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/Mergemat/celare/internal/node"
	"golang.org/x/sys/unix"
)

// IdentityPreflight runs before an explicit switch. PacketLauncher repeats
// the check because the saved pairing can change while the old VPN stops.
func IdentityPreflight(configDir string, owner int) func(node.Node, time.Duration) error {
	return func(n node.Node, validFor time.Duration) error {
		if n.Protocol != node.Continuity {
			return nil
		}
		_, err := servicePairFor(configDir, n, owner, validFor)
		return err
	}
}

func servicePair(configDir string, n node.Node, owner int) (certPair, error) {
	return servicePairFor(configDir, n, owner, 0)
}

func servicePairFor(configDir string, n node.Node, owner int, validFor time.Duration) (certPair, error) {
	if owner <= 0 || uint64(owner) > math.MaxUint32 || !filepath.IsAbs(configDir) {
		return certPair{}, errors.New("continuity requires a non-root owner and absolute configuration directory")
	}
	return checkedPairFor(configDir, n, uint32(owner), time.Now(), validFor)
}

// ContinuityExpiry reports the earlier public certificate deadline to the
// device owner, even after expiry. Omit it if either file can't be trusted.
func ContinuityExpiry(configDir string, n node.Node) *time.Time {
	owner := os.Geteuid()
	if owner <= 0 || uint64(owner) > math.MaxUint32 {
		return nil
	}
	var end time.Time
	err := inspectContinuityIdentity(configDir, n, uint32(owner), func(_ string, cert *x509.Certificate) error {
		if end.IsZero() || cert.NotAfter.Before(end) {
			end = cert.NotAfter.UTC()
		}
		return nil
	})
	if err != nil {
		return nil
	}
	return &end
}

func checkContinuityIdentity(configDir string, n node.Node, owner uint32, now time.Time) error {
	_, err := checkedPair(configDir, n, owner, now)
	return err
}

// Keep an in-memory fingerprint of the two public certificates only.
// A pairing renewal invalidates any core prepared from the previous pair.
type certPair struct{ device, gateway [sha256.Size]byte }

func checkedPair(configDir string, n node.Node, owner uint32, now time.Time) (certPair, error) {
	return checkedPairFor(configDir, n, owner, now, 0)
}

func checkedPairFor(configDir string, n node.Node, owner uint32, now time.Time, validFor time.Duration) (certPair, error) {
	var pair certPair
	err := inspectContinuityIdentity(configDir, n, owner, func(role string, cert *x509.Certificate) error {
		if now.After(cert.NotAfter) {
			return fmt.Errorf("Continuity %s certificate has expired. Check both clocks and replace the pairing on the Mac and gateway", role)
		}
		if now.Before(cert.NotBefore) {
			return fmt.Errorf("Continuity %s certificate is not valid yet. Check the clock on the Mac and gateway", role)
		}
		if validFor > 0 && !cert.NotAfter.After(now.Add(validFor)) {
			return fmt.Errorf("Continuity %s certificate expires before the trial can roll back. Replace the pairing on the Mac and gateway first", role)
		}
		// A healthy primary can otherwise conceal a broken alternate until
		// the next handoff. Check both IPs before stopping a working VPN.
		if role == "gateway" {
			pair.gateway = sha256.Sum256(cert.Raw)
			if cert.VerifyHostname(n.Address) != nil {
				return errors.New("Continuity gateway certificate does not cover the configured IP. Check the saved pairing")
			}
			if n.Packet.Alternate != "" {
				alt, err := netip.ParseAddrPort(n.Packet.Alternate)
				if err != nil || cert.VerifyHostname(alt.Addr().String()) != nil {
					return errors.New("Continuity gateway certificate does not cover the alternate IP. Check the saved pairing")
				}
			}
		} else {
			pair.device = sha256.Sum256(cert.Raw)
		}
		return nil
	})
	return pair, err
}

// The service runs as root, so check against the account that will run the
// core. Inspect only metadata for device.key. The core alone loads the
// private key and authenticates both ends when it connects.
func inspectContinuityIdentity(configDir string, n node.Node, owner uint32, inspect func(string, *x509.Certificate) error) error {
	if err := n.ValidateContinuity(); err != nil {
		return err
	}
	if !filepath.IsAbs(configDir) {
		return errors.New("Continuity requires an absolute configuration directory")
	}

	// Anchor each step to the directory just verified. The configuration
	// root and shared parent may also be managed by the administrator.
	dir := unix.AT_FDCWD
	for i, name := range []string{filepath.Clean(configDir), "continuity", n.Username} {
		fd, err := unix.Openat(dir, name, unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_RDONLY, 0)
		if dir != unix.AT_FDCWD {
			unix.Close(dir)
		}
		if err != nil {
			return identityFileError("profile directory", err)
		}
		dir = fd
		var st unix.Stat_t
		if err := unix.Fstat(dir, &st); err != nil {
			unix.Close(dir)
			return identityFileError("profile directory", err)
		}
		if st.Mode&0022 != 0 || st.Uid != owner && st.Uid != 0 {
			unix.Close(dir)
			return errors.New("Unsafe Continuity profile directory. Use protected directories owned by the device user or root")
		}
		if i == 2 && (st.Uid != owner || st.Mode&07777 != 0700 && st.Mode&07777 != 0500) {
			unix.Close(dir)
			return errors.New("Unsafe Continuity device directory. Use mode 0700 and the device owner's account")
		}
	}
	defer unix.Close(dir)

	var key unix.Stat_t
	if err := unix.Fstatat(dir, "device.key", &key, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return identityFileError("device key", err)
	}
	// A hard link could otherwise make a public-certificate name alias the key.
	if key.Mode&unix.S_IFMT != unix.S_IFREG || key.Uid != owner || key.Nlink != 1 ||
		key.Mode&07777 != 0600 && key.Mode&07777 != 0400 {
		return errors.New("Unsafe Continuity device key. Use a regular device.key owned by the device user with mode 0600 and no links")
	}
	if key.Size <= 0 || key.Size > identityFileLimit {
		return errors.New("Invalid Continuity device key. Check the saved pairing")
	}
	for _, role := range []string{"device", "gateway"} {
		cert, err := readContinuityCertificate(dir, role, owner)
		if err != nil {
			return err
		}
		if err := inspect(role, cert); err != nil {
			return err
		}
	}
	return nil
}

const identityFileLimit = 64 << 10

// Avoid exposing the user's home directory, device ID or certificate data.
func identityFileError(what string, err error) error {
	if errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("Missing Continuity %s. Check the saved pairing", what)
	}
	return fmt.Errorf("Unsafe Continuity %s. Check ownership, permissions and symbolic links", what)
}

func readContinuityCertificate(dir int, role string, owner uint32) (*x509.Certificate, error) {
	name := role + ".pem"
	what := role + " certificate"
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, identityFileError(what, err)
	}
	valid := func(s *unix.Stat_t) bool {
		return s.Mode&unix.S_IFMT == unix.S_IFREG && s.Uid == owner && s.Mode&07022 == 0 && s.Mode&0400 != 0
	}
	if !valid(&st) {
		return nil, fmt.Errorf("Unsafe Continuity %s. Use a regular %s owned by the device user without group or other write access", what, name)
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, identityFileError(what, err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var opened unix.Stat_t
	if unix.Fstat(fd, &opened) != nil || !valid(&opened) || opened.Dev != st.Dev || opened.Ino != st.Ino {
		return nil, fmt.Errorf("Unsafe Continuity %s. Check the saved pairing", what)
	}
	invalid := fmt.Errorf("Invalid Continuity %s. Check the saved pairing", what)
	data, err := io.ReadAll(io.LimitReader(f, identityFileLimit+1))
	if err != nil || len(data) > identityFileLimit {
		return nil, invalid
	}
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		!bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return nil, invalid
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, invalid
	}
	return cert, nil
}
