package ui

import (
	"net/url"
	"testing"
	"time"
)

// A tenant's form: the quotas it sets, the empty ones left, and what it
// refuses.
func TestTenantUpdate(t *testing.T) {
	req, err := tenantUpdate("t1", url.Values{"state": {"suspended"}, "max_destinations": {"5"}, "max_object_size": {"1048576"},
		"min_retry_initial": {"500ms"}, "max_active_jobs": {""}})
	q := req.GetQuotas()
	if err != nil || req.GetId() != "t1" || req.GetState() != "suspended" || q.GetMaxDestinations() != 5 || q.GetMaxActiveJobs() != 0 ||
		q.GetMaxObjectSize() != 1<<20 || q.GetMinRetryInitial().AsDuration() != 500*time.Millisecond || q.GetMaxRetryInterval() != nil {
		t.Errorf("%v %v", req, err)
	}
	for k, v := range map[string]string{"max_destinations": "0", "max_active_jobs": "x", "max_object_size": "-1", "max_retry_interval": "soon", "min_retry_initial": "-1s"} {
		if _, err := tenantUpdate("t1", url.Values{k: {v}}); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
}
