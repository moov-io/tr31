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
	"errors"
	"os"
	"os/exec"
	"testing"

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
