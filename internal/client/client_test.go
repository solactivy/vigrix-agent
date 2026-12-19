package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/solactivy/vigrix-agent/internal/protocol"
)

func TestEnrollAndAuth(t *testing.T) {
	var gotAuth, gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotUA = r.Header.Get("Authorization"), r.Header.Get("User-Agent")
		switch r.URL.Path {
		case "/api/agent/v1/enroll":
			var in protocol.EnrollRequest
			json.NewDecoder(r.Body).Decode(&in)
			if in.Token != "vgen_tok" {
				w.WriteHeader(401)
				w.Write([]byte(`{"error":"invalid_token","message":"The enrollment token is not valid"}`))
				return
			}
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(protocol.EnrollResponse{DeviceID: "dev-1", Secret: "vgds_s", Config: protocol.Config{HeartbeatSeconds: 60, ChecksEveryMinutes: 15}})
		case "/api/agent/v1/heartbeat":
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unknown_device","message":"gone"}`))
		case "/api/agent/v1/self":
			w.WriteHeader(204)
		default:
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
		}
	}))
	defer srv.Close()
	ctx := context.Background()

	res, err := New(srv.URL, "").Enroll(ctx, protocol.EnrollRequest{Token: "vgen_tok"})
	if err != nil || res.DeviceID != "dev-1" || res.Config.ChecksEveryMinutes != 15 {
		t.Fatalf("Enroll = %+v, %v", res, err)
	}
	if gotAuth != "" || gotUA == "" {
		t.Fatalf("enroll sends no secret and a user agent: auth=%q ua=%q", gotAuth, gotUA)
	}

	_, err = New(srv.URL, "").Enroll(ctx, protocol.EnrollRequest{Token: "bad"})
	var api *APIError
	if !errors.As(err, &api) || api.Status != 401 || api.Code != "invalid_token" {
		t.Fatalf("bad token: %v", err)
	}

	c := New(srv.URL, "vgds_s")
	if _, err := c.Heartbeat(ctx, protocol.HeartbeatRequest{Version: "0.1.0"}); !errors.Is(err, ErrUnknownDevice) {
		t.Fatalf("heartbeat for a removed device: %v", err)
	}
	if gotAuth != "Bearer vgds_s" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if err := c.Unenroll(ctx); err != nil {
		t.Fatalf("Unenroll: %v", err)
	}

	// A redirect is not followed: the agent talks only to its own server.
	c.base = srv.URL + "/moved"
	if _, err := c.Report(ctx, protocol.ChecksRequest{}); err == nil {
		t.Fatal("a redirect must not be followed")
	}
}
