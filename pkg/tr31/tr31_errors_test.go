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
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCGenerateMAC_ReturnsCipherError(t *testing.T) {
	kb, err := NewKeyBlock(bytes.Repeat([]byte{0x11}, 16), nil)
	require.NoError(t, err)

	mac, err := kb.cGenerateMAC([]byte{1, 2, 3, 4, 5}, "C0016P0TE00N0000", make([]byte, 8))
	require.Error(t, err)
	assert.Nil(t, mac)
}

func TestCGenerateMAC_Valid(t *testing.T) {
	kb, err := NewKeyBlock(bytes.Repeat([]byte{0x11}, 16), nil)
	require.NoError(t, err)

	mac, err := kb.cGenerateMAC(bytes.Repeat([]byte{0x22}, 16), "C0016P0TE00N0000", make([]byte, 8))
	require.NoError(t, err)
	assert.Len(t, mac, 4)
}

func TestHeaderDump_BlockTooLong(t *testing.T) {
	h := DefaultHeader()
	require.NoError(t, h.Blocks.Set("KS", strings.Repeat("A", 0x10000)))

	dump, err := h.Dump(16)
	assert.Empty(t, dump)
	var headerErr *HeaderError
	assert.True(t, errors.As(err, &headerErr), "got %v", err)
}

func TestWrap_HeaderDumpError(t *testing.T) {
	kb, err := NewKeyBlock(bytes.Repeat([]byte{0x11}, 16), nil)
	require.NoError(t, err)

	wrapped, err := kb.Wrap(make([]byte, 5000), nil)
	assert.Empty(t, wrapped)
	var headerErr *HeaderError
	assert.True(t, errors.As(err, &headerErr), "got %v", err)
}

func TestWrap_BlockTooLongError(t *testing.T) {
	kb, err := NewKeyBlock(bytes.Repeat([]byte{0x11}, 16), nil)
	require.NoError(t, err)
	require.NoError(t, kb.header.Blocks.Set("KS", strings.Repeat("A", 0x10000)))

	wrapped, err := kb.Wrap(make([]byte, 16), nil)
	assert.Empty(t, wrapped)
	var headerErr *HeaderError
	assert.True(t, errors.As(err, &headerErr), "got %v", err)
}

func TestUnwrap_InvalidHeaderReturnsHeaderError(t *testing.T) {
	kb, err := NewKeyBlock(bytes.Repeat([]byte{0x11}, 16), nil)
	require.NoError(t, err)

	key, err := kb.Unwrap("Z0016P0TE00N0000")
	assert.Nil(t, key)
	var headerErr *HeaderError
	assert.True(t, errors.As(err, &headerErr), "got %v", err)
}

const (
	header1 = "A0016P0TE00N0100"
	header2 = "A0016P0TE00N0200"
)

func TestHeaderLoad_TruncatedInputReturnsError(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{"empty", ""},
		{"five characters", "B0016"},
		{"fifteen characters", "B0016P0TE00N020"},
		{"block id cut after header", header1},
		{"block id cut to one character", header1 + "K"},
		{"second block id cut to one character", header2 + "KS06AAK"},
		{"second block missing", header2 + "KS06AA"},
		{"block length cut", header1 + "KS0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := DefaultHeader()
			require.NotPanics(t, func() {
				_, err := h.Load(tc.header)
				var headerErr *HeaderError
				require.True(t, errors.As(err, &headerErr), "got %v", err)
			})
		})
	}
}

func TestUnwrap_TruncatedBlocksReturnsError(t *testing.T) {
	for _, keyBlock := range []string{
		"B0016",
		"A000000000001000002700000000000000000000000000000000000",
	} {
		kb, err := NewKeyBlock(make([]byte, 16), nil)
		require.NoError(t, err)

		require.NotPanics(t, func() {
			key, err := kb.Unwrap(keyBlock)
			require.Error(t, err)
			require.Nil(t, key)
		})
	}
}

func TestHeaderLoad_ShortLastBlock(t *testing.T) {
	tests := []struct {
		name       string
		header     string
		wantBlocks map[string]string
	}{
		{"padding block with one character", header1 + "PB050", map[string]string{}},
		{"block without data", header1 + "KS04", map[string]string{"KS": ""}},
		{"block with one character", header1 + "KS051", map[string]string{"KS": "1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := DefaultHeader()
			n, err := h.Load(tc.header)
			require.NoError(t, err)
			require.Equal(t, len(tc.header), n)
			require.Equal(t, tc.wantBlocks, h.GetBlocks())
		})
	}
}

func TestHeaderLoad_DumpOutputLoadsBack(t *testing.T) {
	h := DefaultHeader()
	require.NoError(t, h.Blocks.Set("KS", "AAAAAAA"))

	dump, err := h.Dump(16)
	require.NoError(t, err)

	loaded := DefaultHeader()
	_, err = loaded.Load(dump)
	require.NoError(t, err)
	require.Equal(t, h.GetBlocks(), loaded.GetBlocks())
}

func TestHeaderLoad_ShortLastBlockWrongLength(t *testing.T) {
	for _, header := range []string{
		header1 + "KS06",
		header1 + "KS03",
		header1 + "KS0G",
		header1 + "KS05",
	} {
		h := DefaultHeader()
		_, err := h.Load(header)
		require.Error(t, err, header)
	}
}
