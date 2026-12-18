// File purpose: Keeps the last authenticated display settings and assigned sounds across boots.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/RealisLux/NeoDSE/internal/device"
	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/provisioning"
	"github.com/RealisLux/NeoDSE/internal/regularfile"
	"github.com/RealisLux/NeoDSE/internal/settings"
	"github.com/RealisLux/NeoDSE/internal/strictjson"
)

const agentStateDir = "/var/lib/neodse-agent"

type settingsCache struct {
	dir               string
	key               []byte
	agentID, revision string
	since             int64
}

type cachedDisplay struct {
	AgentID  string            `json:"agent_id"`
	Snapshot settings.Snapshot `json:"snapshot"`
	Since    int64             `json:"since"`
	MAC      []byte            `json:"mac"`
}

// Snapshot.Valid checks that Revision covers every setting and audio digest.
func (c *settingsCache) tag(id, revision string, since int64) []byte {
	mac := hmac.New(sha256.New, c.key)
	mac.Write([]byte(id + "\x00" + revision))
	fmt.Fprintf(mac, "\x00%d", since)
	return mac.Sum(nil)
}

func cachePermissions(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || info.Mode().Perm()&0077 != 0 {
		return errors.New("unexpected cache owner or permissions")
	}
	return nil
}

func checkCacheDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("expected a private cache directory")
	}
	return cachePermissions(info)
}

func (c *settingsCache) load() (settings.Snapshot, error) {
	var record cachedDisplay
	data, err := regularfile.Read(filepath.Join(c.dir, "settings.json"), 64<<10, cachePermissions)
	if err != nil {
		return settings.Snapshot{}, err
	}
	if strictjson.Decode(bytes.NewReader(data), &record) != nil ||
		!identity.ValidAgentID(record.AgentID) || !record.Snapshot.Valid() ||
		record.Since <= 0 || !hmac.Equal(record.MAC, c.tag(record.AgentID, record.Snapshot.Revision, record.Since)) {
		return settings.Snapshot{}, errors.New("invalid settings cache or changed device/controller")
	}
	c.agentID, c.revision, c.since = record.AgentID, record.Snapshot.Revision, record.Since
	return record.Snapshot, nil
}

func (c *settingsCache) save(id string, s settings.Snapshot) error {
	if !identity.ValidAgentID(id) || !s.Valid() {
		return errors.New("invalid display snapshot")
	}
	if c.agentID == id && c.revision == s.Revision {
		return nil
	}
	// Limit diagnostics to the current verified assignment, even across restarts.
	since := c.since
	if c.agentID != id {
		since = time.Now().UnixMicro()
	}
	data, err := json.Marshal(cachedDisplay{id, s, since, c.tag(id, s.Revision, since)})
	if err != nil {
		return err
	}
	if err = provisioning.AtomicWriteOwned(filepath.Join(c.dir, "settings.json"), data, 0600, os.Geteuid(), os.Getegid()); err != nil {
		return err
	}
	c.agentID, c.revision, c.since = id, s.Revision, since
	return c.prune(s.Sizes)
}

func (c *settingsCache) clear() error {
	c.agentID, c.revision, c.since = "", "", 0
	if err := os.Remove(filepath.Join(c.dir, "settings.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return c.prune(nil)
}

func (c *settingsCache) prune(keep map[string]int) error {
	dir := filepath.Join(c.dir, "sounds")
	if err := checkCacheDir(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".wav")
		if ok && settings.Custom(id) && keep[id] == 0 {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *settingsCache) loadSounds(s settings.Snapshot) *soundCache {
	sounds := &soundCache{clips: make(map[string][]byte)}
	dir := filepath.Join(c.dir, "sounds")
	if checkCacheDir(dir) != nil {
		return sounds
	}
	for id, n := range s.Sizes {
		data, err := regularfile.Read(filepath.Join(dir, id+".wav"), int64(n), cachePermissions)
		if err == nil && validClip(id, n, data) {
			sounds.clips[id] = data
		}
	}
	return sounds
}

func validClip(id string, size int, data []byte) bool {
	return len(data) == size && settings.Digest(data) == id && settings.ValidWAV(data)
}

func (c *settingsCache) saveSound(id string, data []byte) error {
	dir := filepath.Join(c.dir, "sounds")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := checkCacheDir(dir); err != nil {
		return err
	}
	if !settings.Custom(id) || !validClip(id, len(data), data) {
		return errors.New("invalid cached sound")
	}
	return provisioning.AtomicWriteOwned(filepath.Join(dir, id+".wav"), data, 0600, os.Geteuid(), os.Getegid())
}

func notifyLocalReady(address string) error {
	if address == "" {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Net: "unixgram", Name: address})
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, err = conn.Write([]byte("READY=1"))
	return err
}

// Restore presentation only. Enrollment still needs a fresh proof of key
// possession, and only the controller can populate a.config.Agent.ID.
func (a *Agent) restoreCache(dir string) {
	if err := checkCacheDir(dir); err != nil {
		a.cacheFailed.Store(true)
		a.infof("! Cannot use local settings directory: %v", err)
		return
	}
	key, err := device.SettingsCacheKey(a.config)
	if err != nil {
		a.cacheFailed.Store(true)
		a.infof("! Cannot bind local settings to display: %v", err)
		return
	}
	a.cache = &settingsCache{dir: dir, key: key}
	s, err := a.cache.load()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			a.infof("! Ignoring local display settings: %v", err)
		}
		if err := a.cache.clear(); err != nil {
			a.infof("! Cannot clear local settings: %v", err)
		}
		return
	}
	a.publishSettings(s, false)
	a.sounds.Store(a.cache.loadSounds(s))
	if err := a.cache.prune(s.Sizes); err != nil {
		a.infof("! Cannot prune alert sounds: %v", err)
	}
	// On a cold boot there is no active compositor. Publish the validated
	// two-field request before READY=1, without requesting an agent exit.
	if a.outputDir != "" && a.outputRecord("active") == "" && a.outputRecord("pending") == "" {
		a.writeOutput(outputRequest(s.Values))
	}
}
