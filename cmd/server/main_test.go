// Licensed to The Moov Authors under one or more contributor
// license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright
// ownership. The Moov Authors licenses this file to you under
// the Apache License, Version 2.0 (the "License"); you may
// not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package main

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const runMainEnv = "TR31_RUN_MAIN"

func TestInvalidAdminAddress(t *testing.T) {
	if os.Getenv(runMainEnv) == "1" {
		main()
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestInvalidAdminAddress$")
	cmd.Env = append(os.Environ(), runMainEnv+"=1", "HTTP_ADMIN_BIND_ADDRESS=invalid", "HTTP_BIND_ADDRESS=127.0.0.1:0")
	out, err := cmd.CombinedOutput()

	var exitErr *exec.ExitError
	require.True(t, errors.As(err, &exitErr), "output: %s", out)
	require.Equal(t, 1, exitErr.ExitCode(), "output: %s", out)
	require.Contains(t, string(out), "problem starting admin http")
	require.NotContains(t, string(out), "panic")
}

func TestGracefulShutdownOnSIGTERM(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not support sending SIGTERM to a process")
	}
	if os.Getenv(runMainEnv) == "1" {
		main()
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestGracefulShutdownOnSIGTERM$")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.Env = append(os.Environ(), runMainEnv+"=1", "HTTP_ADMIN_BIND_ADDRESS=127.0.0.1:19116", "HTTP_BIND_ADDRESS=127.0.0.1:18106")
	require.NoError(t, cmd.Start())

	// Wait until the server accepts requests.
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get("http://127.0.0.1:18106/ping")
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatalf("server did not start: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		require.NoError(t, err, "server must exit with code 0 after SIGTERM: %s", out.String())
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("server did not stop after SIGTERM")
	}
	require.Contains(t, out.String(), "shutdown signal received", "output: %s", out.String())
	require.NotContains(t, out.String(), "errored=true", "clean shutdown must not log an error: %s", out.String())
	require.NotContains(t, out.String(), "Server closed", "clean shutdown must not log an error: %s", out.String())
}
