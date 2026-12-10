package alert

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWhatAWebhookAnsweredIsKeptForItsRule(t *testing.T) {
	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no such hook", http.StatusNotFound)
	}))
	defer gone.Close()
	fine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer fine.Close()

	d := NewDispatcher(nil, nil, nil)
	d.deliver(context.Background(), queuedSend{id: "r-gone", url: gone.URL + "/secret-token", body: []byte("{}")})
	d.deliver(context.Background(), queuedSend{id: "r-fine", url: fine.URL, body: []byte("{}")})
	d.deliver(context.Background(), queuedSend{id: "r-dead", url: "http://127.0.0.1:1/secret-token", body: []byte("{}")})

	if st := d.Delivery("r-gone"); st == nil || st.Failed != 1 || !strings.Contains(st.LastError, "404") {
		t.Fatalf("a webhook that answers 404: %+v", st)
	}
	if st := d.Delivery("r-fine"); st == nil || st.Failed != 0 || st.LastDeliveredAt == "" {
		t.Fatalf("a webhook that takes it: %+v", st)
	}
	st := d.Delivery("r-dead")
	if st == nil || st.Failed != 1 {
		t.Fatalf("a webhook that cannot be reached: %+v", st)
	}
	if strings.Contains(st.LastError, "secret-token") {
		t.Fatalf("the error kept for a rule spells out its webhook URL: %q", st.LastError)
	}
	if d.Delivery("r-never") != nil {
		t.Fatal("a rule nothing was sent for has a delivery record")
	}
}
