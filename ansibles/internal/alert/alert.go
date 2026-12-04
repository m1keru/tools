// Package alert tells the owner what needs a human: a node down or blocked.
package alert

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Sender interface{ Send(text string) error }

// Telegram sends through a bot the owner made. API is empty in real use.
type Telegram struct {
	Token  string       `json:"token"`
	ChatID string       `json:"chat_id"`
	API    string       `json:"-"`
	Client *http.Client `json:"-"`
}

func (t Telegram) Send(text string) error {
	api := t.API
	if api == "" {
		api = "https://api.telegram.org"
	}
	c := t.Client
	if c == nil {
		c = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := c.PostForm(api+"/bot"+t.Token+"/sendMessage", url.Values{"chat_id": {t.ChatID}, "text": {text}})
	if err != nil {
		// The request URL carries the token; keep it out of the message.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("Telegram не ответил: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("Telegram ответил %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

// Load reads {"token": "...", "chat_id": "..."}.
func Load(path string) (Telegram, error) {
	var t Telegram
	b, err := os.ReadFile(path)
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return t, fmt.Errorf("%s: %v", path, err)
	}
	if t.Token == "" || t.ChatID == "" {
		return t, fmt.Errorf("%s: нужны token и chat_id", path)
	}
	return t, nil
}

// ErrNoBot means this node has no bot: entries never get one, exits get it
// from `alert set`. An alert waiting on it is kept and sent once it comes.
var ErrNoBot = errors.New("бот для алертов не задан")

// File reads the bot from its file at every send, so a bot set after the
// node started reaches it without a restart.
type File string

func (f File) Send(text string) error {
	t, err := Load(string(f))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNoBot
	}
	if err != nil {
		return err
	}
	return t.Send(text)
}
