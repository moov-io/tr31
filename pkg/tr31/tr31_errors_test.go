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
