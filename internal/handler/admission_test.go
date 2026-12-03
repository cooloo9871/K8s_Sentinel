package handler

import "testing"

// The same two events, batched each way a sender does it.
func TestAuditItemsReadsEveryBatching(t *testing.T) {
	a := `{"auditID":"a","verb":"create","responseStatus":{"code":422,"message":"ValidatingAdmissionPolicy 'p' denied"}}`
	b := `{"auditID":"b","verb":"patch","annotations":{"k":"v"}}`
	for name, body := range map[string]string{
		"the kube-apiserver's EventList": `{"kind":"EventList","apiVersion":"audit.k8s.io/v1","items":[` + a + `,` + b + `]}`,
		"a JSON array":                   `[` + a + `,` + b + `]`,
		"one to a line":                  a + "\n" + b + "\n",
		"an empty line between":          a + "\n\n" + b,
	} {
		items, err := auditItems([]byte(body))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(items) != 2 || items[0].AuditID != "a" || items[1].AuditID != "b" ||
			items[0].ResponseStatus.Code != 422 || items[1].Annotations["k"] != "v" {
			t.Errorf("%s: got %+v", name, items)
		}
	}

	if items, err := auditItems([]byte(`{"kind":"EventList","items":[]}`)); err != nil || len(items) != 0 {
		t.Errorf("an empty list: %+v %v", items, err)
	}
	if items, err := auditItems([]byte(a)); err != nil || len(items) != 1 {
		t.Errorf("one event alone: %+v %v", items, err)
	}
	if _, err := auditItems([]byte(`not json`)); err == nil {
		t.Error("a body that is not JSON was accepted")
	}
}
