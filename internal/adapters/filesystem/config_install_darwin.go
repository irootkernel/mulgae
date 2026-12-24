//go:build darwin && arm64

package filesystem

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"

	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

var _ ports.ConfigInstaller = (*SecureWriter)(nil)
var _ ports.SplitConfigInstaller = (*SecureWriter)(nil)

func (writer *SecureWriter) PrepareConfigDirectory(ctx context.Context, root ports.AnchoredRoot) (ports.ConfigDirectoryReceipt, error) {
	if ctx == nil || !root.Valid() {
		return ports.ConfigDirectoryReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationNotObserved, fmt.Errorf("invalid request"))
	}
	if err := ctx.Err(); err != nil {
		return ports.ConfigDirectoryReceipt{}, err
	}
	rootFD, err := openAnchoredRoot(root)
	if err != nil {
		return ports.ConfigDirectoryReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationNotObserved, err)
	}
	defer closeFD(rootFD)
	rootIdentity, err := privateDirectoryIdentityForFD(rootFD)
	if err != nil {
		return ports.ConfigDirectoryReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationNotObserved, err)
	}
	created := false
	mulgaeFD, openErr := unix.Openat(rootFD, ".mulgae", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(openErr, unix.ENOENT) {
		if err := unix.Mkdirat(rootFD, ".mulgae", privateDirectoryMode); err != nil {
			stage := ports.ConfigInstallStagePreinstall
			if errors.Is(err, unix.EEXIST) {
				stage = ports.ConfigInstallStagePrivateDirRace
			}
			return ports.ConfigDirectoryReceipt{}, ports.NewConfigInstallError(stage, ports.ConfigDestinationNotObserved, err)
		}
		created = true
		mulgaeFD, openErr = unix.Openat(rootFD, ".mulgae", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if openErr != nil {
		return ports.ConfigDirectoryReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationNotObserved, openErr)
	}
	defer closeFD(mulgaeFD)
	var mulgaeStat unix.Stat_t
	if err := unix.Fstat(mulgaeFD, &mulgaeStat); err == nil && mulgaeStat.Uid == uint32(os.Geteuid()) && mulgaeStat.Mode&unix.S_IFMT == unix.S_IFDIR && mulgaeStat.Mode&0o7777 == 0o755 {
		if err := unix.Fchmod(mulgaeFD, privateDirectoryMode); err != nil {
			return ports.ConfigDirectoryReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, observeConfig(mulgaeFD), err)
		}
	}
	if err := verifyPrivateDirectory(mulgaeFD); err != nil {
		return ports.ConfigDirectoryReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, observeConfig(mulgaeFD), err)
	}
	mulgaeIdentity, err := privateDirectoryIdentityForFD(mulgaeFD)
	if err != nil {
		return ports.ConfigDirectoryReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, observeConfig(mulgaeFD), err)
	}
	proof, err := configDirectoryIdentity(rootIdentity, mulgaeIdentity)
	if err != nil {
		return ports.ConfigDirectoryReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, observeConfig(mulgaeFD), err)
	}
	receipt, err := ports.NewVerifiedConfigDirectoryReceipt(created, proof)
	if err != nil {
		return ports.ConfigDirectoryReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, observeConfig(mulgaeFD), err)
	}
	if created {
		if err := unix.Fsync(rootFD); err != nil {
			return receipt, ports.NewConfigInstallError(ports.ConfigInstallStageRootSync, observeConfig(mulgaeFD), err)
		}
	}
	return receipt, nil
}

func (writer *SecureWriter) InstallConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	return writer.installNamedConfig(ctx, root, prepared, "config.yaml", data)
}

func (writer *SecureWriter) InstallConfigBundle(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, projectData, localData []byte) (ports.ConfigInstallReceipt, error) {
	projectReceipt, err := writer.installNamedConfig(ctx, root, prepared, "config.yaml", projectData)
	if err != nil {
		return projectReceipt, err
	}
	localReceipt, err := writer.installNamedConfig(ctx, root, prepared, "local.yaml", localData)
	if err == nil || localReceipt.Installed() {
		return localReceipt, err
	}
	return projectReceipt, ports.NewConfigInstallError(ports.ConfigInstallStageBundlePartial, ports.ConfigDestinationPresent, err)
}

func (writer *SecureWriter) InstallLocalConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	return writer.installNamedConfig(ctx, root, prepared, "local.yaml", data)
}

func (writer *SecureWriter) RefreshLocalConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	return writer.replaceNamedConfig(ctx, root, prepared, "local.yaml", data)
}

func (writer *SecureWriter) openVerifiedConfigDirectory(root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, name string) (int, int, ports.ConfigDirectoryIdentity, error) {
	expectedProof, ok := prepared.Identity()
	if !ok {
		return -1, -1, ports.ConfigDirectoryIdentity{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationNotObserved, fmt.Errorf("missing prepared directory identity"))
	}
	rootFD, err := openAnchoredRoot(root)
	if err != nil {
		return -1, -1, ports.ConfigDirectoryIdentity{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationNotObserved, err)
	}
	rootIdentity, err := privateDirectoryIdentityForFD(rootFD)
	if err != nil {
		closeFD(rootFD)
		return -1, -1, ports.ConfigDirectoryIdentity{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationNotObserved, err)
	}
	directoryFD, err := unix.Openat(rootFD, ".mulgae", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		closeFD(rootFD)
		return -1, -1, ports.ConfigDirectoryIdentity{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationNotObserved, err)
	}
	if err := verifyPrivateDirectory(directoryFD); err != nil {
		state := observeNamedConfig(directoryFD, name)
		closeFD(directoryFD)
		closeFD(rootFD)
		return -1, -1, ports.ConfigDirectoryIdentity{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, state, err)
	}
	directoryIdentity, err := privateDirectoryIdentityForFD(directoryFD)
	if err != nil {
		closeFD(directoryFD)
		closeFD(rootFD)
		return -1, -1, ports.ConfigDirectoryIdentity{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationNotObserved, err)
	}
	actualProof, err := configDirectoryIdentity(rootIdentity, directoryIdentity)
	if err != nil || !actualProof.Equal(expectedProof) {
		state := observeNamedConfig(directoryFD, name)
		closeFD(directoryFD)
		closeFD(rootFD)
		return -1, -1, ports.ConfigDirectoryIdentity{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreparedIdentity, state, errors.Join(err, fmt.Errorf("prepared directory identity changed")))
	}
	return rootFD, directoryFD, actualProof, nil
}

func (writer *SecureWriter) installNamedConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, name string, data []byte) (ports.ConfigInstallReceipt, error) {
	if ctx == nil || !root.Valid() || len(data) < 1 {
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationNotObserved, fmt.Errorf("invalid request"))
	}
	rootFD, directoryFD, actualProof, err := writer.openVerifiedConfigDirectory(root, prepared, name)
	if err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	defer closeFD(rootFD)
	defer closeFD(directoryFD)

	if state := observeNamedConfig(directoryFD, name); state == ports.ConfigDestinationPresent {
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStageCollision, state, unix.EEXIST)
	}
	if err := ctx.Err(); err != nil {
		state := observeNamedConfig(directoryFD, name)
		stage := ports.ConfigInstallStagePreinstall
		if state == ports.ConfigDestinationPresent {
			stage = ports.ConfigInstallStageCollision
		}
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(stage, state, err)
	}

	identity, err := atomicWritePrivateFile(directoryFD, name, data, false)
	if err != nil {
		state := ports.ConfigDestinationAbsent
		stage := ports.ConfigInstallStagePreinstall
		if errors.Is(err, unix.EEXIST) {
			state = ports.ConfigDestinationPresent
			stage = ports.ConfigInstallStageCollision
		}
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(stage, state, err)
	}
	return buildVerifiedConfigInstallReceipt(directoryFD, name, actualProof, identity, data)
}

func (writer *SecureWriter) replaceNamedConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, name string, data []byte) (ports.ConfigInstallReceipt, error) {
	if ctx == nil || !root.Valid() || len(data) == 0 {
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationNotObserved, fmt.Errorf("invalid request"))
	}
	rootFD, directoryFD, actualProof, err := writer.openVerifiedConfigDirectory(root, prepared, name)
	if err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	defer closeFD(rootFD)
	defer closeFD(directoryFD)

	if observeNamedConfig(directoryFD, name) != ports.ConfigDestinationPresent {
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStageCollision, ports.ConfigDestinationAbsent, unix.ENOENT)
	}
	if err := verifyExistingPrivateConfig(directoryFD, name); err != nil {
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationPresent, err)
	}
	if err := ctx.Err(); err != nil {
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationPresent, err)
	}

	identity, err := atomicWritePrivateFile(directoryFD, name, data, true)
	if err != nil {
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationPresent, err)
	}
	return buildVerifiedConfigInstallReceipt(directoryFD, name, actualProof, identity, data)
}

func buildVerifiedConfigInstallReceipt(
	directoryFD int,
	name string,
	directoryProof ports.ConfigDirectoryIdentity,
	identity secureFileIdentity,
	data []byte,
) (ports.ConfigInstallReceipt, error) {
	sum := sha256.Sum256(data)
	configProof, err := ports.NewConfigFileIdentity(identity.device, identity.inode, uint32(os.Geteuid()), 0o600, 1, int64(len(data)), fmt.Sprintf("sha256:%x", sum))
	if err != nil {
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStageFinalReattestation, ports.ConfigDestinationPresent, err)
	}
	receipt, err := ports.NewVerifiedConfigInstallReceipt(directoryProof, configProof)
	if err != nil {
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStageFinalReattestation, ports.ConfigDestinationPresent, err)
	}
	var stat unix.Stat_t
	if err := unix.Fstatat(directoryFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return receipt, ports.NewConfigInstallError(ports.ConfigInstallStageFinalReattestation, observeNamedConfig(directoryFD, name), err)
	}
	if stat.Nlink != 1 {
		return receipt, ports.NewConfigInstallError(ports.ConfigInstallStageFinalReattestation, ports.ConfigDestinationPresent, fmt.Errorf("config link count changed"))
	}
	if err := validateSecureFileAt(directoryFD, name, identity); err != nil {
		return receipt, ports.NewConfigInstallError(ports.ConfigInstallStageFinalReattestation, observeNamedConfig(directoryFD, name), err)
	}
	return receipt, nil
}

func verifyExistingPrivateConfig(directoryFD int, name string) error {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer closeFD(fd)
	if err := verifyPrivateRegularFile(fd); err != nil {
		return err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Nlink != 1 {
		return fmt.Errorf("config link count is not one")
	}
	return nil
}

func configDirectoryIdentity(root, private privateDirectoryIdentity) (ports.ConfigDirectoryIdentity, error) {
	return ports.NewConfigDirectoryIdentity(root.device, root.inode, root.uid, root.mode, private.device, private.inode, private.uid, private.mode)
}

func observeConfig(directoryFD int) ports.ConfigDestinationState {
	return observeNamedConfig(directoryFD, "config.yaml")
}

func observeNamedConfig(directoryFD int, name string) ports.ConfigDestinationState {
	var stat unix.Stat_t
	err := unix.Fstatat(directoryFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return ports.ConfigDestinationPresent
	}
	if errors.Is(err, unix.ENOENT) {
		return ports.ConfigDestinationAbsent
	}
	return ports.ConfigDestinationNotObserved
}
