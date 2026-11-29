package process

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dihedron/veho/pkg/plugin"
	"github.com/dihedron/veho/pkg/plugin/file"
)

// echoDriver is file whose client expands into one item, its pinned base
// the options it was given.
type echoDriver struct{ plainDriver }

func (d echoDriver) Open(ctx context.Context, cfg plugin.Config, creds plugin.Credentials) (plugin.Client, error) {
	c, err := d.plainDriver.Open(ctx, cfg, creds)
	return echoClient{c}, err
}

type echoClient struct{ plugin.Client }

func (echoClient) Expand(_ context.Context, _ plugin.Ref, o plugin.ExpandOptions) (plugin.Expansion, error) {
	return plugin.Expansion{Pinned: strings.Join(o.Platforms, ",") + "|" + o.Referrers + "|" + o.RefName,
		Items: []plugin.Item{{Key: "x", Size: 1, Data: []byte("d")}}}, nil
}

// OCI-T9: ExpandOptions, and an item's Data, cross the process boundary whole.
func TestExpandOptionsRemote(t *testing.T) {
	ctx := context.Background()
	cfg, _ := json.Marshal(map[string]string{"root": t.TempDir()})
	c, err := inProcess(t, echoDriver{plainDriver{file.New()}}).Open(ctx, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	e, err := c.(plugin.Expander).Expand(ctx, plugin.Ref{Key: "r:1"}, plugin.ExpandOptions{Max: 5,
		Platforms: []string{"linux/amd64", "linux/arm64/v8"}, Referrers: "none", RefName: "v1"})
	if err != nil || e.Pinned != "linux/amd64,linux/arm64/v8|none|v1" || len(e.Items) != 1 || string(e.Items[0].Data) != "d" {
		t.Fatalf("%+v, %v", e, err)
	}
}
