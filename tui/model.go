// Package tui is the Bubble Tea interface. It displays data and sends use
// cases to app.Service. It does not start scanners and it does not query SQL.
package tui

import (
	"context"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/alexandrebouttierdev/secscanner/internal/app"
	"github.com/alexandrebouttierdev/secscanner/internal/config"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/scan"
	"github.com/alexandrebouttierdev/secscanner/internal/storage/sqlite"
)

type screen int

const (
	screenDash screen = iota
	screenEngines
	screenNew
	screenProgress
	screenFindings
	screenHistory
	screenCompare
	screenVulns
	screenSettings
)

// Model is the TUI state.
type Model struct {
	svc    *app.Service
	screen screen
	width  int
	height int
	errMsg string
	info   string
	cursor int

	dash         app.Dashboard
	engines      []model.EngineInfo
	scans        []sqlite.ScanListItem
	findings     []model.Finding
	vulns        []model.Vulnerability
	comparisons  []model.Comparison
	detail       *app.ComparisonDetail
	history      []model.VulnHistory
	activeScan   string
	scanID       string
	engineState  map[string]scan.Event
	events       <-chan scan.Event
	scanFinished bool

	pathInput   textinput.Model
	focusPath   bool
	chosen      map[string]bool
	engineOrder []string

	justify    textinput.Model
	askingJust bool
	nextStatus model.VulnStatus
	baselineID string
	spinner    spinner.Model
	draft      config.Config
}

// Run starts the full-screen interface.
func Run(svc *app.Service) error {
	m := newModel(svc)
	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err := p.Run()
	return err
}

func newModel(svc *app.Service) Model {
	path := textinput.New()
	path.Placeholder = "/chemin/du/projet"
	path.CharLimit = 512
	path.Width = 48
	just := textinput.New()
	just.Placeholder = "justification"
	just.CharLimit = 240
	just.Width = 48
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	chosen := map[string]bool{}
	order := config.Names()
	for _, n := range order {
		chosen[n] = true
	}
	return Model{
		svc:         svc,
		screen:      screenDash,
		pathInput:   path,
		justify:     just,
		chosen:      chosen,
		engineOrder: order,
		spinner:     sp,
		engineState: map[string]scan.Event{},
		draft:       svc.Config(),
		focusPath:   true,
	}
}

func (m Model) Init() tea.Cmd {
	return tea.Batch(m.spinner.Tick, loadDash(m.svc), ensureEngines(m.svc))
}

type dashMsg struct {
	data app.Dashboard
	err  error
}
type enginesMsg struct {
	data []model.EngineInfo
	err  error
}
type scansMsg struct {
	data []sqlite.ScanListItem
	err  error
}
type findingsMsg struct {
	data []model.Finding
	err  error
}
type vulnsMsg struct {
	data []model.Vulnerability
	err  error
}
type histMsg struct {
	data []model.VulnHistory
	err  error
}
type cmpMsg struct {
	data []model.Comparison
	err  error
}
type detailMsg struct {
	data app.ComparisonDetail
	err  error
}
type startedMsg struct {
	id     string
	events <-chan scan.Event
	err    error
}
type infoMsg struct{ text string }
type errMsg struct{ err error }
type installMsg struct {
	path string
	err  error
}
type ensuredMsg struct {
	n   int
	err error
}
type closedScan struct{}

func ensureEngines(svc *app.Service) tea.Cmd {
	return func() tea.Msg {
		n, err := svc.EnsureEngines(context.Background())
		return ensuredMsg{n: n, err: err}
	}
}

func loadDash(svc *app.Service) tea.Cmd {
	return func() tea.Msg {
		d, err := svc.Dashboard(context.Background())
		return dashMsg{d, err}
	}
}

func loadEngines(svc *app.Service) tea.Cmd {
	return func() tea.Msg {
		e, err := svc.Engines(context.Background())
		return enginesMsg{e, err}
	}
}

func loadScans(svc *app.Service) tea.Cmd {
	return func() tea.Msg {
		s, err := svc.ListScans(context.Background())
		return scansMsg{s, err}
	}
}

func loadFindings(svc *app.Service, id string) tea.Cmd {
	return func() tea.Msg {
		f, err := svc.Findings(context.Background(), id)
		return findingsMsg{f, err}
	}
}

func loadVulns(svc *app.Service) tea.Cmd {
	return func() tea.Msg {
		v, err := svc.Vulnerabilities(context.Background(), "")
		return vulnsMsg{v, err}
	}
}

func loadHist(svc *app.Service, id string) tea.Cmd {
	return func() tea.Msg {
		h, err := svc.VulnHistory(context.Background(), id)
		return histMsg{h, err}
	}
}

func loadCmp(svc *app.Service) tea.Cmd {
	return func() tea.Msg {
		c, err := svc.Comparisons(context.Background(), "")
		return cmpMsg{c, err}
	}
}

func loadDetail(svc *app.Service, id string) tea.Cmd {
	return func() tea.Msg {
		d, err := svc.Comparison(context.Background(), id)
		return detailMsg{d, err}
	}
}

func waitEvent(ch <-chan scan.Event) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return closedScan{}
		}
		return ev
	}
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.pathInput.Width = max(20, msg.Width-8)
		return m, nil
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd
	case ensuredMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
		} else if msg.n > 0 {
			m.info = "Moteurs installés automatiquement."
		}
		return m, tea.Batch(loadDash(m.svc), loadEngines(m.svc))
	case installMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.info = "installé : " + msg.path
		return m, loadEngines(m.svc)
	case dashMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.dash = msg.data
		return m, nil
	case enginesMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.engines = msg.data
		return m, nil
	case scansMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.scans = msg.data
		return m, nil
	case findingsMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.findings = msg.data
		m.screen = screenFindings
		return m, nil
	case vulnsMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.vulns = msg.data
		return m, nil
	case histMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.history = msg.data
		return m, nil
	case cmpMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.comparisons = msg.data
		return m, nil
	case detailMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.detail = &msg.data
		return m, nil
	case startedMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.scanID = msg.id
		m.events = msg.events
		m.engineState = map[string]scan.Event{}
		m.scanFinished = false
		m.screen = screenProgress
		m.info = "scan " + msg.id
		return m, waitEvent(msg.events)
	case scan.Event:
		if m.engineState == nil {
			m.engineState = map[string]scan.Event{}
		}
		if msg.Engine != "" {
			m.engineState[msg.Engine] = msg
		}
		if msg.Done {
			m.scanFinished = true
			m.info = "scan terminé : " + string(msg.ScanStatus)
			return m, loadDash(m.svc)
		}
		return m, waitEvent(m.events)
	case closedScan:
		m.scanFinished = true
		return m, nil
	case infoMsg:
		m.info = msg.text
		return m, nil
	case errMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
		}
		return m, nil
	case pairMsg:
		m.vulns = msg.vulns
		m.history = msg.hist
		m.info = "statut mis à jour"
		return m, nil
	case tea.KeyMsg:
		return m.onKey(msg)
	}
	return m, nil
}

func (m Model) onKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.askingJust {
		return m.onJustify(msg)
	}
	if m.screen == screenNew && m.focusPath {
		if msg.String() == "esc" {
			m.focusPath = false
			m.pathInput.Blur()
			return m, nil
		}
		if msg.String() == "tab" || msg.String() == "enter" && m.pathInput.Value() == "" {
			m.focusPath = false
			m.pathInput.Blur()
			return m, nil
		}
		if msg.String() == "enter" {
			return m.startScan()
		}
		if msg.String() == "ctrl+c" {
			return m, tea.Quit
		}
		var cmd tea.Cmd
		m.pathInput, cmd = m.pathInput.Update(msg)
		return m, cmd
	}
	switch msg.String() {
	case "ctrl+c", "q":
		if m.scanID != "" && !m.scanFinished {
			m.svc.CancelScan(m.scanID)
		}
		return m, tea.Quit
	case "esc":
		m.detail = nil
		m.history = nil
		m.screen = screenDash
		m.cursor = 0
		m.errMsg = ""
		return m, loadDash(m.svc)
	case "d":
		m.screen = screenDash
		m.cursor = 0
		return m, loadDash(m.svc)
	case "e":
		m.screen = screenEngines
		m.cursor = 0
		return m, loadEngines(m.svc)
	case "n":
		m.screen = screenNew
		m.focusPath = true
		m.pathInput.Focus()
		m.cursor = 0
		return m, loadEngines(m.svc)
	case "h":
		m.screen = screenHistory
		m.cursor = 0
		m.detail = nil
		return m, loadScans(m.svc)
	case "v":
		m.screen = screenVulns
		m.cursor = 0
		m.history = nil
		return m, loadVulns(m.svc)
	case "p":
		if m.screen != screenNew {
			m.screen = screenCompare
			m.cursor = 0
			m.detail = nil
			return m, loadCmp(m.svc)
		}
	case "s":
		if m.screen != screenNew && m.screen != screenProgress {
			m.screen = screenSettings
			m.cursor = 0
			m.draft = m.svc.Config()
			return m, nil
		}
	case "r":
		return m.refresh()
	}
	switch m.screen {
	case screenNew:
		return m.onNew(msg)
	case screenProgress:
		if msg.String() == "x" && !m.scanFinished && m.scanID != "" {
			m.svc.CancelScan(m.scanID)
			m.info = "annulation demandée"
		}
	case screenHistory:
		return m.onHistory(msg)
	case screenFindings:
		return m.onFindings(msg)
	case screenCompare:
		return m.onCompare(msg)
	case screenVulns:
		return m.onVulns(msg)
	case screenSettings:
		return m.onSettings(msg)
	case screenEngines:
		return m.onEngines(msg)
	case screenDash:
		return m.move(msg, m.listLen()), nil
	}
	return m, nil
}

func (m Model) onEngines(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m = m.move(msg, len(m.engines))
	if msg.String() != "i" || len(m.engines) == 0 {
		return m, nil
	}
	name := m.engines[m.cursor].Name
	if name == "inventory" {
		m.info = "inventory est intégré au binaire"
		return m, nil
	}
	m.info = "installation de " + name
	svc := m.svc
	return m, func() tea.Msg {
		path, err := svc.InstallEngine(context.Background(), name)
		return installMsg{path: path, err: err}
	}
}

func (m Model) refresh() (tea.Model, tea.Cmd) {
	switch m.screen {
	case screenDash:
		return m, loadDash(m.svc)
	case screenEngines, screenNew:
		return m, loadEngines(m.svc)
	case screenHistory:
		return m, loadScans(m.svc)
	case screenVulns:
		return m, loadVulns(m.svc)
	case screenCompare:
		return m, loadCmp(m.svc)
	case screenFindings:
		if m.activeScan != "" {
			return m, loadFindings(m.svc, m.activeScan)
		}
	}
	return m, nil
}

func (m Model) listLen() int {
	switch m.screen {
	case screenEngines:
		return len(m.engines)
	case screenHistory:
		return len(m.scans)
	case screenFindings:
		return len(m.findings)
	case screenVulns:
		return len(m.vulns)
	case screenCompare:
		if m.detail != nil {
			return len(m.detail.Items)
		}
		return len(m.comparisons)
	case screenNew:
		return len(m.engineOrder)
	default:
		return 0
	}
}

func (m Model) move(msg tea.KeyMsg, n int) Model {
	switch msg.String() {
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if n > 0 && m.cursor < n-1 {
			m.cursor++
		}
	}
	return m
}

func (m Model) onNew(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k", "down", "j":
		m = m.move(msg, len(m.engineOrder))
	case " ":
		if m.cursor >= 0 && m.cursor < len(m.engineOrder) {
			name := m.engineOrder[m.cursor]
			m.chosen[name] = !m.chosen[name]
		}
	case "tab":
		m.focusPath = true
		m.pathInput.Focus()
		return m, nil
	case "enter":
		return m.startScan()
	}
	return m, nil
}

func (m Model) startScan() (tea.Model, tea.Cmd) {
	path := strings.TrimSpace(m.pathInput.Value())
	var names []string
	for _, n := range m.engineOrder {
		if m.chosen[n] {
			names = append(names, n)
		}
	}
	m.focusPath = false
	m.pathInput.Blur()
	svc := m.svc
	return m, func() tea.Msg {
		id, ch, err := svc.StartScan(context.Background(), path, names)
		return startedMsg{id: id, events: ch, err: err}
	}
}

func (m Model) onHistory(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m = m.move(msg, len(m.scans))
	if len(m.scans) == 0 {
		return m, nil
	}
	cur := m.scans[m.cursor]
	switch msg.String() {
	case "enter":
		m.activeScan = cur.Scan.ID
		return m, loadFindings(m.svc, cur.Scan.ID)
	case "b":
		m.baselineID = cur.Scan.ID
		m.info = "référence : " + short(cur.Scan.ID)
	}
	if msg.String() == "c" && m.baselineID != "" && m.baselineID != cur.Scan.ID {
		base, current := m.baselineID, cur.Scan.ID
		svc := m.svc
		m.info = "comparaison manuelle en file d'attente"
		return m, func() tea.Msg {
			id, err := svc.CompareManual(context.Background(), base, current)
			if err != nil {
				return errMsg{err}
			}
			return infoMsg{text: "comparaison " + short(id) + " en attente"}
		}
	}
	return m, nil
}

func (m Model) onFindings(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m = m.move(msg, len(m.findings))
	if m.activeScan == "" {
		return m, nil
	}
	format := ""
	switch msg.String() {
	case "1":
		format = "json"
	case "2":
		format = "sarif"
	case "3":
		format = "html"
	}
	if format == "" {
		return m, nil
	}
	id := m.activeScan
	svc := m.svc
	return m, func() tea.Msg {
		path, err := svc.Export(context.Background(), id, format)
		if err != nil {
			return errMsg{err}
		}
		return infoMsg{text: "export " + path}
	}
}

func (m Model) onCompare(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.detail != nil {
		m = m.move(msg, len(m.detail.Items))
		if msg.String() == "backspace" || msg.String() == "left" {
			m.detail = nil
		}
		return m, nil
	}
	m = m.move(msg, len(m.comparisons))
	if msg.String() == "enter" && len(m.comparisons) > 0 {
		id := m.comparisons[m.cursor].ID
		return m, loadDetail(m.svc, id)
	}
	return m, nil
}

func (m Model) onVulns(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m = m.move(msg, len(m.vulns))
	if len(m.vulns) == 0 {
		return m, nil
	}
	cur := m.vulns[m.cursor]
	switch msg.String() {
	case "enter":
		return m, loadHist(m.svc, cur.ID)
	case "o":
		return m.applyStatus(model.VulnOpen)
	case "a":
		return m.ask(model.VulnAcceptedRisk)
	case "f":
		return m.ask(model.VulnFalsePositive)
	case "u":
		return m.ask(model.VulnResolved)
	}
	return m, nil
}

func (m Model) ask(status model.VulnStatus) (tea.Model, tea.Cmd) {
	m.askingJust = true
	m.nextStatus = status
	m.justify.SetValue("")
	m.justify.Focus()
	return m, nil
}

func (m Model) applyStatus(status model.VulnStatus) (tea.Model, tea.Cmd) {
	if len(m.vulns) == 0 {
		return m, nil
	}
	id := m.vulns[m.cursor].ID
	svc := m.svc
	return m, func() tea.Msg {
		if err := svc.Transition(context.Background(), id, status, ""); err != nil {
			return errMsg{err}
		}
		return vulnsLoadedPair(svc, id)
	}
}

func (m Model) onJustify(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "esc" {
		m.askingJust = false
		m.justify.Blur()
		return m, nil
	}
	if msg.String() == "enter" {
		m.askingJust = false
		m.justify.Blur()
		if len(m.vulns) == 0 {
			return m, nil
		}
		id := m.vulns[m.cursor].ID
		status := m.nextStatus
		why := m.justify.Value()
		svc := m.svc
		return m, func() tea.Msg {
			if err := svc.Transition(context.Background(), id, status, why); err != nil {
				return errMsg{err}
			}
			return vulnsLoadedPair(svc, id)
		}
	}
	var cmd tea.Cmd
	m.justify, cmd = m.justify.Update(msg)
	return m, cmd
}

type pairMsg struct {
	vulns []model.Vulnerability
	hist  []model.VulnHistory
	err   error
}

func vulnsLoadedPair(svc *app.Service, id string) tea.Msg {
	v, err := svc.Vulnerabilities(context.Background(), "")
	if err != nil {
		return errMsg{err}
	}
	h, err := svc.VulnHistory(context.Background(), id)
	if err != nil {
		return errMsg{err}
	}
	return pairMsg{v, h, nil}
}

func (m Model) onSettings(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	// 0 concurrency, 1 timeout minutes, 2 semgrep rules prompt via path? keep simple numeric fields
	switch msg.String() {
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < 4 {
			m.cursor++
		}
	case "left", "-":
		m.nudge(-1)
	case "right", "+", "=":
		m.nudge(1)
	case "enter":
		draft := m.draft
		svc := m.svc
		return m, func() tea.Msg {
			if err := svc.UpdateConfig(draft); err != nil {
				return errMsg{err}
			}
			if svc.RestartPending() {
				return infoMsg{text: "enregistré — certains paramètres attendent un redémarrage"}
			}
			return infoMsg{text: "configuration enregistrée"}
		}
	}
	return m, nil
}

func (m *Model) nudge(dir int) {
	switch m.cursor {
	case 0:
		m.draft.Scan.MaxConcurrency += dir
		if m.draft.Scan.MaxConcurrency < 1 {
			m.draft.Scan.MaxConcurrency = 1
		}
		if m.draft.Scan.MaxConcurrency > 8 {
			m.draft.Scan.MaxConcurrency = 8
		}
	case 1:
		m.draft.Scan.GlobalTimeout += config.Duration(time.Duration(dir) * time.Minute)
		if m.draft.Scan.GlobalTimeout.Std() < time.Minute {
			m.draft.Scan.GlobalTimeout = config.Duration(time.Minute)
		}
		if m.draft.Scan.GlobalTimeout.Std() > 12*time.Hour {
			m.draft.Scan.GlobalTimeout = config.Duration(12 * time.Hour)
		}
	case 2:
		m.draft.Scan.GracePeriod += config.Duration(time.Duration(dir) * time.Second)
		if m.draft.Scan.GracePeriod.Std() < time.Second {
			m.draft.Scan.GracePeriod = config.Duration(time.Second)
		}
		if m.draft.Scan.GracePeriod.Std() > 30*time.Second {
			m.draft.Scan.GracePeriod = config.Duration(30 * time.Second)
		}
	case 3:
		m.draft.Engines.Trivy.SkipDBUpdate = !m.draft.Engines.Trivy.SkipDBUpdate
	case 4:
		m.draft.Secrets.AllowEnvFallback = !m.draft.Secrets.AllowEnvFallback
	}
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func clip(s string, n int) string {
	if n < 4 || len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func (m Model) line(i int, text string) string {
	if i == m.cursor {
		return selStyle.Render(text)
	}
	return text
}
