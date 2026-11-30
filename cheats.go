package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Cheat is a saved address that can be re-written without re-scanning.
type Cheat struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	Address   string    `json:"address"`
	Type      string    `json:"type"`
	LastValue string    `json:"lastValue"`
	Process   string    `json:"process"`
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`
}

// cheatFile is the on-disk format: cheats grouped per game/process name.
type cheatFile struct {
	Version int                `json:"version"`
	Games   map[string][]Cheat `json:"games"`
}

// Value types accepted by scanmem's `write` command.
var validWriteTypes = map[string]bool{
	"i8": true, "i16": true, "i32": true, "i64": true,
	"f32": true, "f64": true, "bytearray": true, "string": true,
}

var addrRe = regexp.MustCompile(`^[0-9a-f]{1,16}$`)

func normalizeAddress(a string) (string, error) {
	a = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a)), "0x")
	if !addrRe.MatchString(a) {
		return "", fmt.Errorf("invalid address %q (expected hex)", a)
	}
	if a = strings.TrimLeft(a, "0"); a == "" {
		a = "0"
	}
	return a, nil
}

func validateValue(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", errors.New("value is required")
	}
	if len(v) > 256 {
		return "", errors.New("value too long")
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("value contains control characters")
		}
	}
	return v, nil
}

// CheatStore persists cheats to a JSON file.
type CheatStore struct {
	path   string
	mu     sync.Mutex
	cheats []Cheat
}

func NewCheatStore(path string) (*CheatStore, error) {
	cs := &CheatStore{path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cs, nil
	}
	if err != nil {
		return nil, err
	}
	var f cheatFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for game, list := range f.Games {
		for _, c := range list {
			if c.Process == "" {
				c.Process = game
			}
			if c.ID == "" {
				c.ID = newID()
			}
			cs.cheats = append(cs.cheats, c)
		}
	}
	return cs, nil
}

func (cs *CheatStore) saveLocked() error {
	f := cheatFile{Version: 1, Games: map[string][]Cheat{}}
	for _, c := range cs.cheats {
		f.Games[c.Process] = append(f.Games[c.Process], c)
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(cs.path, append(b, '\n'), 0o644)
}

// List returns cheats, optionally filtered by process name (case-insensitive).
func (cs *CheatStore) List(process string) []Cheat {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	out := []Cheat{}
	for _, c := range cs.cheats {
		if process == "" || strings.EqualFold(c.Process, process) {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].Process, out[j].Process) {
			return strings.ToLower(out[i].Process) < strings.ToLower(out[j].Process)
		}
		return out[i].Created.Before(out[j].Created)
	})
	return out
}

func (cs *CheatStore) Get(id string) (Cheat, bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for _, c := range cs.cheats {
		if c.ID == id {
			return c, true
		}
	}
	return Cheat{}, false
}

// Upsert validates and stores c. An existing ID updates that entry.
func (cs *CheatStore) Upsert(c Cheat) (Cheat, error) {
	var err error
	c.Label = strings.TrimSpace(c.Label)
	if c.Label == "" {
		c.Label = "Address"
	}
	if len(c.Label) > 64 {
		return Cheat{}, errors.New("label too long (max 64)")
	}
	if c.Address, err = normalizeAddress(c.Address); err != nil {
		return Cheat{}, err
	}
	c.Type = strings.ToLower(strings.TrimSpace(c.Type))
	if !validWriteTypes[c.Type] {
		return Cheat{}, fmt.Errorf("invalid type %q (use i8, i16, i32, i64, f32, f64, bytearray, string)", c.Type)
	}
	if c.LastValue != "" {
		if c.LastValue, err = validateValue(c.LastValue); err != nil {
			return Cheat{}, err
		}
	}
	c.Process = strings.TrimSpace(c.Process)
	if c.Process == "" {
		c.Process = "unknown"
	}
	if len(c.Process) > 128 {
		return Cheat{}, errors.New("process name too long")
	}

	cs.mu.Lock()
	defer cs.mu.Unlock()
	now := time.Now().UTC()
	c.Updated = now
	for i := range cs.cheats {
		if c.ID != "" && cs.cheats[i].ID == c.ID {
			c.Created = cs.cheats[i].Created
			old := cs.cheats[i]
			cs.cheats[i] = c
			if err := cs.saveLocked(); err != nil {
				cs.cheats[i] = old
				return Cheat{}, err
			}
			return c, nil
		}
	}
	c.ID = newID()
	c.Created = now
	cs.cheats = append(cs.cheats, c)
	if err := cs.saveLocked(); err != nil {
		cs.cheats = cs.cheats[:len(cs.cheats)-1]
		return Cheat{}, err
	}
	return c, nil
}

func (cs *CheatStore) Delete(id string) (bool, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for i, c := range cs.cheats {
		if c.ID == id {
			old := cs.cheats
			cs.cheats = append(append([]Cheat{}, cs.cheats[:i]...), cs.cheats[i+1:]...)
			if err := cs.saveLocked(); err != nil {
				cs.cheats = old
				return false, err
			}
			return true, nil
		}
	}
	return false, nil
}

func (cs *CheatStore) SetLastValue(id, v string) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for i := range cs.cheats {
		if cs.cheats[i].ID == id {
			cs.cheats[i].LastValue = v
			cs.cheats[i].Updated = time.Now().UTC()
			return cs.saveLocked()
		}
	}
	return errors.New("cheat not found")
}
