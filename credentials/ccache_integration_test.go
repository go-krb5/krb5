// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/test"
	"github.com/go-krb5/krb5/test/testdata"
	"github.com/go-krb5/krb5/types"
)

const (
	kinitCmd = "kinit"
	kvnoCmd  = "kvno"
	klistCmd = "klist"
	spn      = "HTTP/host.test.gokrb5"
)

type output struct {
	buf   *bytes.Buffer
	lines []string
	*sync.Mutex
}

func newOutput() *output {
	return &output{
		buf:   &bytes.Buffer{},
		lines: []string{},
		Mutex: &sync.Mutex{},
	}
}

func (rw *output) Write(p []byte) (int, error) {
	rw.Lock()
	defer rw.Unlock()

	return rw.buf.Write(p)
}

func (rw *output) Lines() []string {
	rw.Lock()
	defer rw.Unlock()

	s := bufio.NewScanner(rw.buf)
	for s.Scan() {
		rw.lines = append(rw.lines, s.Text())
	}

	return rw.lines
}

func login() error {
	file, err := os.Create("/etc/krb5.conf")
	if err != nil {
		return fmt.Errorf("cannot open krb5.conf: %w", err)
	}
	defer file.Close()

	fmt.Fprintf(file, testdata.KRB5_CONF)

	cmd := exec.Command(kinitCmd, "testuser1@TEST.GOKRB5")

	stdinR, stdinW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	cmd.Stdin = stdinR
	cmd.Stderr = stderrW

	if err = cmd.Start(); err != nil {
		return fmt.Errorf("could not start %s command: %w", kinitCmd, err)
	}

	go func() {
		_, _ = io.WriteString(stdinW, "passwordvalue")
		_ = stdinW.Close()
	}()

	errBuf := new(bytes.Buffer)

	go func() {
		_, _ = io.Copy(errBuf, stderrR)
		_ = stderrR.Close()
	}()

	if err = cmd.Wait(); err != nil {
		return fmt.Errorf("%s did not run successfully: %w stderr: %s", kinitCmd, err, errBuf.String())
	}

	return nil
}

func getServiceTkt() (err error) {
	cmd := exec.Command(kvnoCmd, spn)

	if err = cmd.Start(); err != nil {
		return fmt.Errorf("could not start %s command: %w", kvnoCmd, err)
	}

	if err = cmd.Wait(); err != nil {
		return fmt.Errorf("%s did not run successfully: %w", kvnoCmd, err)
	}

	return nil
}

func klist() (lines []string, err error) {
	cmd := exec.Command(klistCmd, "-Aef")

	stdout := newOutput()
	cmd.Stdout = stdout

	if err = cmd.Start(); err != nil {
		return []string{}, fmt.Errorf("could not start %s command: %w", klistCmd, err)
	}

	if err = cmd.Wait(); err != nil {
		return []string{}, fmt.Errorf("%s did not run successfully: %w", klistCmd, err)
	}

	return stdout.Lines(), nil
}

func loadCCache() (*CCache, error) {
	usr, _ := user.Current()
	cpath := "/tmp/krb5cc_" + usr.Uid

	return LoadCCache(cpath)
}

func TestLoadCCache(t *testing.T) {
	test.Privileged(t)

	require.NoError(t, login())

	c, err := loadCCache()
	assert.NoError(t, err)

	pn := c.GetClientPrincipalName()
	assert.Equal(t, "testuser1", pn.PrincipalNameString())
	assert.Equal(t, "TEST.GOKRB5", c.GetClientRealm())
}

func TestCCacheEntries(t *testing.T) {
	test.Privileged(t)

	require.NoError(t, login())
	require.NoError(t, getServiceTkt())

	clist, err := klist()
	require.NoError(t, err)

	t.Log("OS Creds Cache contents:")

	for _, l := range clist {
		t.Log(l)
	}

	c, err := loadCCache()
	assert.NoError(t, err)

	creds := c.GetEntries()

	var found bool

	n := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, spn)
	for _, cred := range creds {
		if cred.Server.PrincipalName.Equal(n) {
			found = true
			break
		}
	}

	assert.True(t, found)
}
