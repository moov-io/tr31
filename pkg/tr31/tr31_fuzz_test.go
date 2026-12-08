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

package tr31

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

var fuzzKeyBlockSeeds = []struct {
	kbpk string
	kb   string
}{
	{"AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB", "A0088M3TC00E000062C2C14D8785A01A9E8283525CA96F490D0CC6346FC7C2AC1E6FF354468910379AA5BBA6"},
	{"AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB", "B0096M3TC00E0000B6CD513680EF255FC0DC590726FD0129A7CF6602E7F271631AB4EE7350642F11181AF4CC12F12FD9"},
	{"AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB", "C0088M3TC00E0000A53CF172FE6562E7FDD5E6482E8925DA46F7FFE4D1BAD49EB33A9EDBB96A8A8D39F13A31"},
	{"89E88CF7931444F334BD7547FC3F380C", "B0120P0TE12E0100KS1800604B120F9292800000E6E28F097CB0350B2EB2DF520947F779FA34D9759CEE7E0DEEACF8353DB778D47FA4EC20DA3A9754"},
	{"B8ED59E0A279A295E9F5ED7944FD06B9", "A0112P0TE12E0200KS1400604B120F929280PB047A1BB737854CD7AF58A8A1E4506A942277EDA76EBA6BA228AF62ADDA3AD8799E8B2C8CD7"},
	{"88E1AB2A2E3DD38C1FA039A536500CC8A87AB9D62DC92C01058FA79F44657DE6", "D0112P0AE00E0000B82679114F470F540165EDFBF7E250FCEA43F810D215F8D207E2E417C07156A27E8E31DA05F7425509593D03A457DC34"},
	{"88E1AB2A2E3DD38C1FA039A536500CC8A87AB9D62DC92C01058FA79F44657DE6", "D0144P0AE00E00002C77FA3F4A553BED6E88AE5C172A4166E3D4ACA8E2AC71C158A476FAC12C13C3829DE55D3AB54C48F4C4FEF7AC75E90FC47F1B77E7B19A73ED46E64410082557"},
}

func FuzzUnwrap(f *testing.F) {
	for _, s := range fuzzKeyBlockSeeds {
		kbpk, err := hex.DecodeString(s.kbpk)
		require.NoError(f, err)
		f.Add(kbpk, s.kb)
	}
	f.Add([]byte{}, "")
	f.Add(bytes.Repeat([]byte{1}, 16), "B0016P0TE00N0000")

	f.Fuzz(func(t *testing.T, kbpk []byte, keyBlock string) {
		if len(kbpk) == 0 {
			return
		}
		kb, err := NewKeyBlock(kbpk, nil)
		require.NoError(t, err)

		key, err := kb.Unwrap(keyBlock)
		if err != nil {
			return
		}

		maskedLen := len(key)
		rewrapped, err := kb.Wrap(key, &maskedLen)
		require.NoError(t, err)
		kb2, err := NewKeyBlock(kbpk, nil)
		require.NoError(t, err)
		again, err := kb2.Unwrap(rewrapped)
		require.NoError(t, err)
		require.Equal(t, key, again)
	})
}

func FuzzHeaderLoad(f *testing.F) {
	f.Add("B0000P0TE00N0000xxxxxxxx")
	f.Add("B0000P0TE00N0100KS1800604B120F9292800000xxxxxxxx")
	f.Add("B0000P0TE00N0400KS1800604B120F9292800000T104T20600PB0600")
	f.Add("D0144P0AE00E0000")

	f.Fuzz(func(t *testing.T, header string) {
		h := DefaultHeader()
		n, err := h.Load(header)
		if err != nil {
			return
		}
		require.GreaterOrEqual(t, n, 16)
		require.LessOrEqual(t, n, len(header))

		dumped, err := h.Dump(16)
		if err != nil {
			return
		}
		require.GreaterOrEqual(t, len(dumped), 16)
		h2 := DefaultHeader()
		_, err = h2.Load(dumped)
		require.NoError(t, err)
		require.Equal(t, h.VersionID, h2.VersionID)
		require.Equal(t, h.KeyUsage, h2.KeyUsage)
		require.Equal(t, h.Algorithm, h2.Algorithm)
		require.Equal(t, h.ModeOfUse, h2.ModeOfUse)
		require.Equal(t, h.VersionNum, h2.VersionNum)
		require.Equal(t, h.Exportability, h2.Exportability)
		require.Equal(t, h.Blocks._blocks, h2.Blocks._blocks)
	})
}

func FuzzWrapUnwrapRoundTrip(f *testing.F) {
	f.Add("A", bytes.Repeat([]byte{0x41}, 16), bytes.Repeat([]byte{0x45}, 16))
	f.Add("B", bytes.Repeat([]byte{0x41}, 24), bytes.Repeat([]byte{0x45}, 16))
	f.Add("C", bytes.Repeat([]byte{0x41}, 8), bytes.Repeat([]byte{0x45}, 24))
	f.Add("D", bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x45}, 32))
	f.Add("D", bytes.Repeat([]byte{0x41}, 16), []byte{})

	f.Fuzz(func(t *testing.T, version string, kbpk, key []byte) {
		if len(kbpk) == 0 {
			return
		}
		h, err := NewHeader(version, "P0", "T", "E", "00", "N")
		if err != nil {
			return
		}
		kb, err := NewKeyBlock(kbpk, h)
		require.NoError(t, err)

		wrapped, err := kb.Wrap(key, nil)
		if err != nil {
			return
		}

		kb2, err := NewKeyBlock(kbpk, nil)
		require.NoError(t, err)
		got, err := kb2.Unwrap(wrapped)
		require.NoError(t, err)
		require.Equal(t, key, got)
	})
}
