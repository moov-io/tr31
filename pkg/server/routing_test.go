package server

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"

	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/vault/api"
	"github.com/moov-io/tr31/pkg/tr31"

	moovhttp "github.com/moov-io/base/http"
	"github.com/stretchr/testify/require"
)

func allowTestCORS(t *testing.T) {
	t.Helper()
	t.Setenv(moovhttp.CORSAllowedOriginsEnv, "https://moov.io")
	moovhttp.ResetCORSAllowlistForTest()
	t.Cleanup(moovhttp.ResetCORSAllowlistForTest)
}

func mockHttpHandler() http.Handler {
	repository := NewRepositoryInMemory(nil)
	return MakeHTTPHandler(NewService(repository, MODE_MOCK))
}

func TestRouting_ping(t *testing.T) {
	allowTestCORS(t)
	repository := NewRepositoryInMemory(nil)
	mockService := NewService(repository, MODE_MOCK)

	router := MakeHTTPHandler(mockService)

	req := httptest.NewRequest("GET", "/ping", nil)
	req.Header.Set("Origin", "https://moov.io")

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	w.Flush()

	if w.Code != http.StatusOK {
		t.Errorf("bogus HTTP status: %d", w.Code)
	}
	if v := w.Body.String(); v != "PONG" {
		t.Errorf("body: %s", v)
	}

	resp := w.Result()
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Printf("Failed to close response body: %v", err)
		}
	}()
	if v := resp.Header.Get("Access-Control-Allow-Origin"); v != "https://moov.io" {
		t.Errorf("Access-Control-Allow-Origin: %s", v)
	}
}

func TestRouting_create_duplicate_machine(t *testing.T) {
	allowTestCORS(t)
	router := mockHttpHandler()
	requestBody, err := json.Marshal(mockVaultAuthOne())
	require.NoError(t, err)

	expectedMachineIK := "80cae8bed08fe2cc"

	req := httptest.NewRequest("POST", "/machine", bytes.NewReader(requestBody))
	req.Header.Set("Origin", "https://moov.io")
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)
	w.Flush()
	var responseAgain createMachineResponse
	err = json.Unmarshal(w.Body.Bytes(), &responseAgain)
	require.NoError(t, err)
	require.Equal(t, expectedMachineIK, responseAgain.IK)

	requestBodyAgain, err := json.Marshal(mockVaultAuthOne())
	require.NoError(t, err)

	req = httptest.NewRequest("POST", "/machine", bytes.NewReader(requestBodyAgain))
	req.Header.Set("Origin", "https://moov.io")
	w = httptest.NewRecorder()

	router.ServeHTTP(w, req)
	w.Flush()
	var response createMachineResponse
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		log.Printf("Failed to unmarshal response: %v", err)
		return
	}
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "already exists")

}

func TestCreateMachine(t *testing.T) {
	allowTestCORS(t)
	tests := []struct {
		name           string
		requestData    Vault
		expectedStatus int
		expectedIK     string
		expectedError  string
	}{
		{
			name:           "Valid Request",
			requestData:    mockVaultAuthOne(),
			expectedStatus: http.StatusOK,
			expectedIK:     "80cae8bed08fe2cc",
		},
		{
			name:           "Missing Vault Token",
			requestData:    Vault{VaultAddress: "http://localhost:8200"},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "Invalid vault Token",
		},
		{
			name:           "Empty Request Body",
			requestData:    Vault{},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "Invalid Vault Address",
		},
	}

	router := mockHttpHandler()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requestBody, err := json.Marshal(tt.requestData)
			require.NoError(t, err)

			req := httptest.NewRequest("POST", "/machine", bytes.NewReader(requestBody))
			req.Header.Set("Origin", "https://moov.io")
			w := httptest.NewRecorder()

			router.ServeHTTP(w, req)
			w.Flush()

			require.Equal(t, tt.expectedStatus, w.Code)

			if tt.expectedStatus == http.StatusOK {
				var response createMachineResponse
				err := json.Unmarshal(w.Body.Bytes(), &response)
				require.NoError(t, err)
				require.Equal(t, tt.expectedIK, response.IK)

				resp := w.Result()
				defer func() {
					if err := resp.Body.Close(); err != nil {
						log.Printf("Failed to close response body: %v", err)
					}
				}()
				if v := resp.Header.Get("Access-Control-Allow-Origin"); v != "https://moov.io" {
					t.Errorf("Access-Control-Allow-Origin: %s", v)
				}
			} else {
				require.Contains(t, strings.ToLower(w.Body.String()), strings.ToLower(tt.expectedError))
			}
		})
	}
}
func TestGetMachineHandler(t *testing.T) {
	allowTestCORS(t)
	router := mockHttpHandler() // Initialize your mock HTTP handler

	// Define test cases
	tests := []struct {
		name           string
		method         string
		url            string
		body           interface{}
		headers        map[string]string
		expectedStatus int
		validateResp   bool // If true, validate response body
		expectedKey    string
	}{
		{
			name:           "Valid Machine Creation",
			method:         "POST",
			url:            "/machine",
			body:           mockVaultAuthOne(),
			headers:        map[string]string{"Content-Type": "application/json"},
			expectedStatus: http.StatusOK,
			validateResp:   true,
			expectedKey:    "99a16e3a9aeccd3c",
		},
		{
			name:           "Missing Request Body",
			method:         "POST",
			url:            "/machines",
			body:           nil,
			headers:        map[string]string{"Content-Type": "application/json"},
			expectedStatus: http.StatusNotFound,
			validateResp:   false,
		},
		{
			name:           "Invalid JSON Format",
			method:         "POST",
			url:            "/machines",
			body:           "{invalid json}",
			headers:        map[string]string{"Content-Type": "application/json"},
			expectedStatus: http.StatusNotFound,
			validateResp:   false,
		},
		{
			name:           "Fetch Created Machine",
			method:         "GET",
			url:            "/machines",
			body:           nil,
			headers:        map[string]string{"Authorization": "Bearer valid-token"},
			expectedStatus: http.StatusOK,
			validateResp:   true,
			expectedKey:    "80cae8bed08fe2cc",
		},
		{
			name:           "Machine Not Found",
			method:         "GET",
			url:            "/machines/nonexistent",
			body:           nil,
			headers:        map[string]string{"Authorization": "Bearer valid-token"},
			expectedStatus: http.StatusNotFound,
			validateResp:   false,
		},
	}

	// Run test cases
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var reqBody []byte
			var err error

			// Marshal request body if not nil
			if tt.body != nil {
				switch v := tt.body.(type) {
				case string:
					reqBody = []byte(v) // Handle invalid JSON case
				default:
					reqBody, err = json.Marshal(tt.body)
					require.NoError(t, err)
				}
			}

			// Create request
			req, err := http.NewRequest(tt.method, tt.url, bytes.NewBuffer(reqBody))
			require.NoError(t, err)

			// Set headers if provided
			for key, value := range tt.headers {
				req.Header.Set(key, value)
			}

			// Send request
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			// Validate response status
			require.Equal(t, tt.expectedStatus, w.Code)

			if tt.name == "Valid Machine Creation" {
				var response createMachineResponse
				err = json.Unmarshal(w.Body.Bytes(), &response)
				require.NoError(t, err)
			} else if tt.validateResp {
				response2 := getMachinesResponse{}
				err = json.Unmarshal(w.Body.Bytes(), &response2)
				require.NoError(t, err)
				require.Equal(t, 1, len(response2.Machines))
				require.Equal(t, tt.expectedKey, response2.Machines[0].InitialKey)
			} else {
				response2 := getMachinesResponse{}
				println("%v", w.Body.String())
				if w.Code == http.StatusNotFound {

				} else {
					err = json.Unmarshal(w.Body.Bytes(), &response2)
					require.NoError(t, err)
				}
			}
		})
	}
}
func TestFindMachine(t *testing.T) {
	router := mockHttpHandler() // Initialize your mock HTTP handler

	// Define test cases
	tests := []struct {
		name           string
		method         string
		url            string
		body           interface{}
		headers        map[string]string
		expectedStatus int
		validateResp   bool // If true, validate response body
		expectedKey    string
	}{
		{
			name:           "Valid Machine Creation",
			method:         "POST",
			url:            "/machine",
			body:           mockVaultAuthOne(),
			headers:        map[string]string{"Content-Type": "application/json"},
			expectedStatus: http.StatusOK,
			validateResp:   true,
			expectedKey:    "80cae8bed08fe2cc",
		},
		{
			name:           "Find Existing Machine",
			method:         "GET",
			url:            "/machine/80cae8bed08fe2cc",
			body:           nil,
			headers:        map[string]string{"Authorization": "Bearer valid-token"},
			expectedStatus: http.StatusOK,
			validateResp:   true,
			expectedKey:    "80cae8bed08fe2cc",
		},
		{
			name:           "Machine Not Found",
			method:         "GET",
			url:            "/machine/nonexistent",
			body:           nil,
			headers:        map[string]string{"Authorization": "Bearer valid-token"},
			expectedStatus: http.StatusNotFound,
			validateResp:   false,
		},
		{
			name:           "Malformed Request URL",
			method:         "GET",
			url:            "/machine/??",
			body:           nil,
			headers:        map[string]string{"Authorization": "Bearer valid-token"},
			expectedStatus: http.StatusNotFound,
			validateResp:   false,
		},
		{
			name:           "Find Machine Without Initial Key",
			method:         "GET",
			url:            "/machines/",
			body:           nil,
			headers:        map[string]string{"Authorization": "Bearer valid-token"},
			expectedStatus: http.StatusNotFound,
			validateResp:   false,
		},
		{
			name:           "Invalid Method (POST instead of GET)",
			method:         "POST",
			url:            "/machine/99a16e3a9aeccd3c",
			body:           nil,
			headers:        map[string]string{"Authorization": "Bearer valid-token"},
			expectedStatus: http.StatusNotFound,
			validateResp:   false,
		},
	}

	// Run test cases
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var reqBody []byte
			var err error

			// Marshal request body if not nil
			if tt.body != nil {
				switch v := tt.body.(type) {
				case string:
					reqBody = []byte(v) // Handle invalid JSON case
				default:
					reqBody, err = json.Marshal(tt.body)
					require.NoError(t, err)
				}
			}

			// Create request
			req, err := http.NewRequest(tt.method, tt.url, bytes.NewBuffer(reqBody))
			require.NoError(t, err)

			// Set headers if provided
			for key, value := range tt.headers {
				req.Header.Set(key, value)
			}

			// Send request
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			// Validate response status
			require.Equal(t, tt.expectedStatus, w.Code)

			// Validate response body if needed
			if tt.name == "Valid Machine Creation" {
				var response createMachineResponse
				err = json.Unmarshal(w.Body.Bytes(), &response)
				require.NoError(t, err)
			} else if tt.validateResp {
				response3 := findMachineResponse{}
				err = json.Unmarshal(w.Body.Bytes(), &response3)
				require.NoError(t, err)
				require.NotNil(t, response3.Machine)
				require.Equal(t, tt.expectedKey, response3.Machine.InitialKey)
			}
		})
	}
}
func Test_DecryptData(t *testing.T) {
	type decryptRequest struct {
		VaultAdd   string `json:"vaultAdd"`
		VaultToken string `json:"vaultToken"`
		KeyPath    string `json:"keyPath"`
		KeyName    string `json:"keyName"`
		KeyBlock   string `json:"keyBlock"`
	}

	tests := []struct {
		name           string
		method         string
		url            string
		body           interface{}
		headers        map[string]string
		expectedStatus int
		validateResp   bool // If true, validate response body
		expectedKey    string
	}{
		{
			name:           "Valid Machine Creation",
			method:         "POST",
			url:            "/machine",
			body:           mockVaultAuthOne(),
			headers:        map[string]string{"Content-Type": "application/json"},
			expectedStatus: http.StatusOK,
			validateResp:   true,
			expectedKey:    "99a16e3a9aeccd3c",
		},
		{
			name:           "Find Existing Machine",
			method:         "GET",
			url:            "/machine/80cae8bed08fe2cc",
			body:           nil,
			headers:        map[string]string{"Authorization": "Bearer valid-token"},
			expectedStatus: http.StatusOK,
			validateResp:   true,
			expectedKey:    "80cae8bed08fe2cc",
		},
		{
			name:   "Valid Decrypt data",
			method: "POST",
			url:    "/decrypt_data",
			body: decryptRequest{
				VaultAdd:   "mock",
				VaultToken: "mock",
				KeyPath:    "secret/tr31",
				KeyName:    "kbkp",
				KeyBlock:   "A0088M3TC00E000022BD7EC46BBE2A6A73389D1BA6DB63120B386F912839F4679C0523399E4D8D0F1D9A356E"}, // gitleaks:allow
			expectedStatus: http.StatusOK,
			validateResp:   true,
			expectedKey:    "ccccccccccccccccdddddddddddddddd",
		},
		{
			name:   "Missing KeyBlock",
			method: "POST",
			url:    "/decrypt_data",
			body: decryptRequest{
				KeyPath: "secret/tr31",
				KeyName: "kbkp",
			},
			expectedStatus: http.StatusBadRequest,
			validateResp:   false,
		},
		{
			name:   "Invalid KeyBlock Format",
			method: "POST",
			url:    "/decrypt_data",
			body: decryptRequest{
				KeyPath:  "secret/tr31",
				KeyName:  "kbkp",
				KeyBlock: "INVALID_KEYBLOCK_1234",
			},
			expectedStatus: http.StatusBadRequest,
			validateResp:   false,
		},
		{
			name:   "Missing KeyPath",
			method: "POST",
			url:    "/decrypt_data",
			body: decryptRequest{
				KeyName:  "kbkp",
				KeyBlock: "A0088M3TC00E000022BD7EC46BBE2A6A73389D1BA6DB63120B386F912839F4679C0523399E4D8D0F1D9A356E", // gitleaks:allow
			},
			expectedStatus: http.StatusBadRequest,
			validateResp:   false,
		},
		{
			name:           "Invalid HTTP Method",
			method:         "GET",
			url:            "/decrypt_data",
			expectedStatus: http.StatusMethodNotAllowed,
			validateResp:   false,
		},
		{
			name:           "Empty Request Body",
			method:         "POST",
			url:            "/decrypt_data",
			body:           nil,
			expectedStatus: http.StatusBadRequest,
			validateResp:   false,
		},
		{
			name:   "Unexpected JSON Structure",
			method: "POST",
			url:    "/decrypt_data",
			body: map[string]interface{}{
				"wrongField": "unexpected",
			},
			expectedStatus: http.StatusBadRequest,
			validateResp:   false,
		},
	}

	repository := NewRepositoryInMemory(nil)
	mockService := NewService(repository, MODE_MOCK)
	err := mockService.GetSecretManager().WriteSecret(
		"secret/tr31",
		"kbkp",
		"AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCC",
	)
	if err != nil {
		log.Printf("Failed to write secret: %v", err)
		return
	}
	router := MakeHTTPHandler(mockService)

	// Run test cases
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var reqBody []byte
			var err error

			// Marshal request body if not nil
			if tt.body != nil {
				switch v := tt.body.(type) {
				case string:
					reqBody = []byte(v) // Handle invalid JSON case
				default:
					reqBody, err = json.Marshal(tt.body)
					require.NoError(t, err)
				}
			}

			// Create request
			req, err := http.NewRequest(tt.method, tt.url, bytes.NewBuffer(reqBody))
			require.NoError(t, err)

			// Set headers if provided
			for key, value := range tt.headers {
				req.Header.Set(key, value)
			}

			// Send request
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			// Validate response status
			require.Equal(t, tt.expectedStatus, w.Code)

			// Validate response body if needed
			switch tt.name {
			case "Valid Machine Creation":
				var response createMachineResponse
				err = json.Unmarshal(w.Body.Bytes(), &response)
				require.NoError(t, err)
			case "Find Existing Machine":
				response3 := findMachineResponse{}
				err = json.Unmarshal(w.Body.Bytes(), &response3)
				require.NoError(t, err)
				require.NotNil(t, response3.Machine)
				require.Equal(t, tt.expectedKey, response3.Machine.InitialKey)
			default:
				if tt.expectedStatus == http.StatusOK {
					response4 := decryptDataResponse{}
					err = json.Unmarshal(w.Body.Bytes(), &response4)

					require.NoError(t, err)
					require.NotNil(t, response4.Data)
					require.Equal(t, tt.expectedKey, response4.Data)
				}
			}
		})
	}
}

func TestRouting_EncryptData(t *testing.T) {
	allowTestCORS(t)

	repository := NewRepositoryInMemory(nil)
	mockService := NewService(repository, MODE_MOCK)
	verr := mockService.GetSecretManager().WriteSecret(
		"secret/tr31",
		"kbkp",
		"AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCC",
	)
	require.Nil(t, verr)
	router := MakeHTTPHandler(mockService)

	header := HeaderParams{
		VersionId:     "B",
		KeyUsage:      "P0",
		Algorithm:     "T",
		ModeOfUse:     "E",
		KeyVersion:    "00",
		Exportability: "N",
	}

	tests := []struct {
		name           string
		body           map[string]interface{}
		expectedStatus int
		expectedError  string
	}{
		{
			name: "Valid request",
			body: map[string]interface{}{
				"VaultAddr": "mock", "VaultToken": "mock",
				"KeyPath": "secret/tr31", "KeyName": "kbkp",
				"EncryptKey": "ccccccccccccccccdddddddddddddddd",
				"Header":     header,
			},
			expectedStatus: http.StatusOK,
		},
		{
			name: "Missing Header",
			body: map[string]interface{}{
				"VaultAddr": "mock", "VaultToken": "mock",
				"KeyPath": "secret/tr31", "KeyName": "kbkp",
				"EncryptKey": "ccccccccccccccccdddddddddddddddd",
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid header",
		},
		{
			name: "Missing EncryptKey",
			body: map[string]interface{}{
				"KeyPath": "secret/tr31", "KeyName": "kbkp",
				"Header": header,
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid encrypt key",
		},
		{
			name: "Invalid Header value",
			body: map[string]interface{}{
				"KeyPath": "secret/tr31", "KeyName": "kbkp",
				"EncryptKey": "ccccccccccccccccdddddddddddddddd",
				"Header": HeaderParams{
					VersionId: "Z", KeyUsage: "P0", Algorithm: "T",
					ModeOfUse: "E", KeyVersion: "00", Exportability: "N",
				},
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "version ID",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bs, err := json.Marshal(tt.body)
			require.NoError(t, err)

			req := httptest.NewRequest("POST", "/encrypt_data", bytes.NewReader(bs))
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			w.Flush()

			require.Equal(t, tt.expectedStatus, w.Code, w.Body.String())

			var resp map[string]interface{}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			if tt.expectedError != "" {
				errMsg, ok := resp["error"].(string)
				require.True(t, ok, "error must be a string: %v", resp)
				require.Contains(t, errMsg, tt.expectedError)
			} else {
				require.True(t, strings.HasPrefix(resp["data"].(string), "B0096P0TE00N0000"), resp)
			}
		})
	}
}

func TestCodeFrom(t *testing.T) {
	headerErr := fmt.Errorf("failed to create TR-31 header: %w", &tr31.HeaderError{Message: "version ID (Z) is not supported"})
	_, hexErr := hex.DecodeString("ZZZZ")
	_, hexLenErr := hex.DecodeString("ABC")

	tests := []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, http.StatusOK},
		{"missing field", errInvalidKeyPath, http.StatusBadRequest},
		{"already exists", ErrAlreadyExists, http.StatusBadRequest},
		{"not found", ErrNotFound, http.StatusNotFound},
		{"invalid json", fmt.Errorf("%w: %s", errInvalidJSON, "unexpected end of JSON input"), http.StatusBadRequest},
		{"header error", headerErr, http.StatusBadRequest},
		{"key block error", &tr31.KeyBlockError{Message: "key block MAC is not matched"}, http.StatusBadRequest},
		{"non-hex input", fmt.Errorf("failed to decode encryption key: %w", hexErr), http.StatusBadRequest},
		{"odd-length hex input", fmt.Errorf("failed to decode encryption key: %w", hexLenErr), http.StatusBadRequest},
		{"vault secret not found", &VaultError{Message: "Error reading from Vault or no data found:<nil>"}, http.StatusBadRequest},
		{"vault permission denied", &VaultError{Message: "denied", Err: &api.ResponseError{StatusCode: 403}}, http.StatusBadRequest},
		{"vault server error", &VaultError{Message: "down", Err: &api.ResponseError{StatusCode: 503}}, http.StatusServiceUnavailable},
		{"vault too many requests", &VaultError{Message: "busy", Err: &api.ResponseError{StatusCode: 429}}, http.StatusServiceUnavailable},
		{"vault connection refused", &VaultError{Message: "refused", Err: &url.Error{Op: "Get", URL: "http://127.0.0.1:1", Err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}}, http.StatusServiceUnavailable},
		{"vault timeout", &VaultError{Message: "timeout", Err: context.DeadlineExceeded}, http.StatusServiceUnavailable},
		{"vault missing client token", &VaultError{Message: "missing", Err: &api.ResponseError{StatusCode: 400, Errors: []string{"missing client token"}}}, http.StatusBadRequest},
		{"vault other 400", &VaultError{Message: "bad", Err: &api.ResponseError{StatusCode: 400, Errors: []string{"invalid request"}}}, http.StatusBadGateway},
		{"vault 412", &VaultError{Message: "sealed", Err: &api.ResponseError{StatusCode: 412}}, http.StatusBadGateway},
		{"vault unsupported scheme", &VaultError{Message: "scheme", Err: &url.Error{Op: "Get", URL: "ftp://x", Err: errors.New("unsupported protocol scheme")}}, http.StatusBadGateway},
		{"vault other error", &VaultError{Message: "other", Err: errors.New("x")}, http.StatusBadGateway},
		{"unknown error", errors.New("something else"), http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, codeFrom(tt.err))
		})
	}
}

func TestHTTPStatusCodesWithVault(t *testing.T) {
	shouldSkipDockerTest(t)

	router := MakeHTTPHandler(NewService(NewRepositoryInMemory(nil), MODE_VAULT))
	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	decrypt := func(addr, token, path, block string) string {
		return fmt.Sprintf(`{"VaultAddr":%q,"VaultToken":%q,"KeyPath":%q,"KeyName":"kbpk","KeyBlock":%q}`, addr, token, path, block)
	}
	const goodBlock = "B0080P0TE00E000094B420079CC80BA3461F86FE26EFC4A3B8E4FA4C5F5341176EED7B727B8A248E" // gitleaks:allow

	require.Equal(t, http.StatusOK, post("/decrypt_data", decrypt("http://127.0.0.1:8200", "myroot", "secret/data/tr31", goodBlock)).Code)
	require.Equal(t, http.StatusBadRequest, post("/decrypt_data", "{bad").Code)
	require.Equal(t, http.StatusBadRequest, post("/decrypt_data", "").Code)
	require.Equal(t, http.StatusBadRequest, post("/encrypt_data", "[]").Code)
	require.Equal(t, http.StatusBadRequest, post("/decrypt_data", decrypt("http://127.0.0.1:8200", "myroot", "secret/data/tr31", goodBlock[:len(goodBlock)-1]+"F")).Code)
	require.Equal(t, http.StatusBadRequest, post("/decrypt_data", decrypt("http://127.0.0.1:8200", "myroot", "secret/data/does-not-exist", goodBlock)).Code)
	require.Equal(t, http.StatusBadRequest, post("/decrypt_data", decrypt("http://127.0.0.1:8200", "bad-token", "secret/data/tr31", goodBlock)).Code)
	require.Equal(t, http.StatusServiceUnavailable, post("/decrypt_data", decrypt("http://127.0.0.1:1", "myroot", "secret/data/tr31", goodBlock)).Code)

	encrypt := `{"VaultAddr":"http://127.0.0.1:8200","VaultToken":"myroot","KeyPath":"secret/data/tr31","KeyName":"kbpk","EncryptKey":"ZZZZ","Header":{"VersionId":"B","KeyUsage":"P0","Algorithm":"T","ModeOfUse":"E","KeyVersion":"00","Exportability":"N"}}`
	require.Equal(t, http.StatusBadRequest, post("/encrypt_data", encrypt).Code)
}
