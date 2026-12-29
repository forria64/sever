package tui

import (
	"testing"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/jobs"
)

func TestRefreshGuardsAndNavigationReloads(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.targets.gen = 1
	_, cmd := app.Update(textKey("r"))
	if cmd == nil || app.targets.gen != 2 || app.targets.load.status != loadLoading {
		t.Fatalf("refresh start gen=%d status=%v cmd=%v", app.targets.gen, app.targets.load.status, cmd)
	}
	_, cmd = app.Update(textKey("r"))
	if cmd != nil || app.targets.gen != 2 {
		t.Fatalf("in-flight refresh was not ignored: gen=%d cmd=%v", app.targets.gen, cmd)
	}

	app.targets.load.status = loadLoaded
	app.screen = screenDetail
	app.detail = newDetailState("example.com")
	app.overlay = overlayNone
	_, cmd = app.Update(specialKey(tea.KeyEsc))
	if app.screen != screenTargets || cmd == nil || app.targets.gen != 3 {
		t.Fatalf("return to targets did not refresh: screen=%v gen=%d cmd=%v", app.screen, app.targets.gen, cmd)
	}

	app.screen = screenDetail
	app.detail = newDetailState("example.com")
	app.detail.metaGen = 1
	app.detail.status = loadState[jobs.Status]{status: loadLoaded, hasData: true, gen: 1}
	cmd = app.selectSection("hosts")
	if cmd == nil || app.detail.metaGen <= 1 ||
		app.detail.status.status != loadLoading || app.detail.hosts.load.status != loadLoading {
		t.Fatalf("section navigation reload state: meta=%d status=%v hosts=%v",
			app.detail.metaGen, app.detail.status.status, app.detail.hosts.load.status)
	}
}

func TestSpinnerTicksOnlyWhileNeeded(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.targets.gen = 1
	_, cmd := app.Update(targetsLoadedMsg{
		gen: 1, rows: []TargetRow{{Domain: "example.com", State: "running"}}, at: time.Now(),
	})
	if !app.spinning || cmd == nil {
		t.Fatalf("running target did not start spinner: spinning=%v cmd=%v", app.spinning, cmd)
	}
	_, cmd = app.Update(spinner.TickMsg{ID: app.spinner.ID()})
	if cmd == nil || !app.spinning {
		t.Fatalf("spinner tick did not re-arm: spinning=%v cmd=%v", app.spinning, cmd)
	}
	app.targets.gen = 2
	app.targets.load.gen = 2
	_, _ = app.Update(targetsLoadedMsg{
		gen: 2, rows: []TargetRow{{Domain: "example.com", State: "completed"}}, at: time.Now(),
	})
	if app.spinning {
		t.Fatal("spinner kept running after running rows disappeared")
	}
	_, cmd = app.Update(spinner.TickMsg{ID: app.spinner.ID()})
	if cmd != nil {
		t.Fatal("idle spinner re-armed")
	}
}
