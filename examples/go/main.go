package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	staticRoot = "/srv/static"
	mediaRoot  = "/srv/media"
)

var safeFilenameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func forwardedProto(r *http.Request) string {
	raw := r.Header.Get("X-Forwarded-Proto")
	if raw == "" {
		return "http"
	}
	first := strings.TrimSpace(strings.SplitN(raw, ",", 2)[0])
	if first == "" {
		return "http"
	}
	return strings.ToLower(first)
}

func resolveMediaDir() string {
	if info, err := os.Stat(mediaRoot); err == nil && info.IsDir() {
		return mediaRoot
	}
	fallback := "/tmp/media"
	_ = os.MkdirAll(fallback, 0o755)
	return fallback
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func main() {
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found", "path": r.URL.Path})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"service":           "localprod-demo-go",
			"framework":         "go",
			"status":            "ok",
			"x_forwarded_proto": forwardedProto(r),
		})
	})

	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/headers", func(w http.ResponseWriter, r *http.Request) {
		headerMap := make(map[string]string, len(r.Header))
		for key, values := range r.Header {
			headerMap[strings.ToLower(key)] = strings.Join(values, ", ")
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"headers":           headerMap,
			"x_forwarded_proto": forwardedProto(r),
		})
	})

	mux.HandleFunc("/set-cookie", func(w http.ResponseWriter, r *http.Request) {
		isHTTPS := forwardedProto(r) == "https"
		http.SetCookie(w, &http.Cookie{
			Name:     "session",
			Value:    "localprod-demo",
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   isHTTPS,
		})
		writeJSON(w, http.StatusOK, map[string]any{"cookie_set": true, "secure": isHTTPS})
	})

	mux.HandleFunc("/static/app.txt", func(w http.ResponseWriter, _ *http.Request) {
		assetPath := filepath.Join(staticRoot, "app.txt")
		data, err := os.ReadFile(assetPath)
		if err != nil {
			data = []byte("localprod-go-static-asset\n")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	})

	mux.HandleFunc("/media/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/media/")
		if !safeFilenameRe.MatchString(name) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_filename"})
			return
		}
		candidate := filepath.Join(resolveMediaDir(), name)
		data, err := os.ReadFile(candidate)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "filename": name})
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	})

	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if name == "" {
			name = strings.TrimSpace(r.Header.Get("X-Upload-Filename"))
		}
		if name == "" {
			name = "upload.bin"
		}
		if !safeFilenameRe.MatchString(name) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_filename"})
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 128<<20))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read_failed"})
			return
		}
		target := filepath.Join(resolveMediaDir(), name)
		if err := os.WriteFile(target, body, 0o644); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "write_failed"})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"status":   "uploaded",
			"filename": name,
			"bytes":    len(body),
		})
	})

	srv := &http.Server{
		Addr:    fmt.Sprintf("0.0.0.0:%s", port),
		Handler: mux,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	go func() {
		log.Printf("[demo-go] listening on %s", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[demo-go] server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("[demo-go] received shutdown signal; draining connections...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("[demo-go] graceful shutdown error: %v", err)
	}
}
