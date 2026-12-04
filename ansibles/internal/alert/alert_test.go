package alert

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSendPostsChatAndText(t *testing.T) {
	var path, chat, text string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, chat, text = r.URL.Path, r.FormValue("chat_id"), r.FormValue("text")
		w.Write([]byte(`{"ok":true}`))
	}))
	defer api.Close()

	tg := Telegram{Token: "123:secret", ChatID: "42", API: api.URL}
	if err := tg.Send("узел b упал"); err != nil {
		t.Fatal(err)
	}
	if path != "/bot123:secret/sendMessage" || chat != "42" || text != "узел b упал" {
		t.Errorf("got %s chat=%s text=%q", path, chat, text)
	}
}

func TestSendErrorHidesToken(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"ok":false,"description":"Unauthorized"}`, http.StatusUnauthorized)
	}))
	defer api.Close()

	err := Telegram{Token: "123:secret", ChatID: "42", API: api.URL}.Send("x")
	if err == nil {
		t.Fatal("a 401 passed as sent")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Errorf("the error shows the token: %v", err)
	}
}

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "telegram.json")
	if err := os.WriteFile(p, []byte(`{"token":"1:a","chat_id":"7"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tg, err := Load(p)
	if err != nil || tg.Token != "1:a" || tg.ChatID != "7" {
		t.Fatalf("Load: %+v, %v", tg, err)
	}
}

func TestFileWithoutBotIsErrNoBot(t *testing.T) {
	err := File(filepath.Join(t.TempDir(), "telegram.json")).Send("x")
	if !errors.Is(err, ErrNoBot) {
		t.Errorf("no bot file: %v, want ErrNoBot", err)
	}
}
