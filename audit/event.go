// Package audit は、サービスの操作ログの共通の形と出力を置く。
//
// 目的は、認証から操作、ログアウトまでを SIEM で 1 本にたどれるようにすること。項目の名前と意味は iam
// （https://github.com/imohiyoko/iam）の監査ログに合わせてあり、同じ sid で検索すれば両方が並ぶ。
//
// 使い方：
//
//	rec, err := audit.New("sales", audit.NewWriter(os.Stdout))
//	ctx = audit.WithSubject(ctx, audit.Subject{Actor: audit.Actor{Type: "user", ID: "usr_…"}, OrgID: "org_…", SID: "ses_…"})
//	err = rec.Record(ctx, audit.Event{Type: "deals.update", Result: audit.Success})
//
// 形と規則は言語によらない仕様（spec/audit）で決め、ここはその Go の実装。
package audit

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/imohiyoko/imohiyoko-go/trace"
)

// SchemaVersion はイベントの形の版。項目を足すだけなら上げず、名前や意味を変えるときに上げる。
const SchemaVersion = 1

// Result は操作の結果。
type Result string

const (
	Success Result = "success"
	Failure Result = "failure"
)

// 主体の種類。iam の監査ログと同じ。
const (
	ActorUser           = "user"
	ActorServiceAccount = "service_account"
	ActorSystem         = "system"    // 予約した処理など、人もサービスも呼んでいない操作
	ActorAnonymous      = "anonymous" // 認証していない呼び出し
)

// Actor は操作の主体。
type Actor struct {
	Type string `json:"type"`
	// ID は公開 ID（usr_…・sva_…）。メールアドレスなどの個人情報を入れない。
	ID string `json:"id,omitempty"`
}

// Act は、主体の代わりに操作した行為者。形は RFC 8693 の act と同じで、入れ子は前の行為者。
type Act struct {
	Sub      string `json:"sub"`
	ClientID string `json:"client_id,omitempty"`
	Act      *Act   `json:"act,omitempty"`
}

// Subject は、だれの、どのログインの、どの Org（テナント）での操作か。要求を認証したときに WithSubject で ctx に入れる。
type Subject struct {
	Actor Actor  `json:"actor"`
	OrgID string `json:"org_id,omitempty"`
	// SID はログインの系列の ID（OIDC の sid）。認証からログアウトまで変わらず、iam の監査ログとつなぐ鍵になる。
	SID string `json:"sid,omitempty"`
	Act *Act   `json:"act,omitempty"`
	// Impersonation は運営者が主体になりすました操作か（運営者は Act）。ImpersonationRequest はそれを許した依頼の ID。
	Impersonation        bool   `json:"impersonation,omitempty"`
	ImpersonationRequest string `json:"impersonation_request,omitempty"`
}

// Resource は操作の対象。
type Resource struct {
	Type string `json:"type,omitempty"`
	ID   string `json:"id,omitempty"`
}

// Event は操作ログの 1 件。
//
// Version・ID・Time・Service・TraceID は Record が埋める。Subject は、Actor が空なら ctx のもの（WithSubject）になる。
type Event struct {
	Version int       `json:"v"`
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	// Service は出したサービスの名前（New に渡したもの）。
	Service string `json:"service"`
	// Type は出来事の種類。小文字の語をドットでつなぐ（例：deals.update）。サービスの名前は Service にあるので付けない。
	Type   string `json:"type"`
	Result Result `json:"result"`
	Subject
	// TraceID は、1 つの要求がサービスをまたいでも変わらない ID（W3C Trace Context の trace-id）。
	TraceID  string    `json:"trace_id,omitempty"`
	Resource *Resource `json:"resource,omitempty"`
	// Reasons は失敗・拒否の理由のコード（文章ではない）。
	Reasons []string `json:"reasons,omitempty"`
	// Details は補足。個人情報と秘密を入れない（ID で参照する）。秘密らしい項目は Marshal が伏せるが、最後の網であって頼らない。
	Details map[string]any `json:"details,omitempty"`
}

var (
	typeRE    = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*$`)
	serviceRE = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
)

// validate は、SIEM で引けないイベント（種類・結果・主体の無いもの）を拒む。
func (e Event) validate() error {
	switch {
	case !typeRE.MatchString(e.Type) || len(e.Type) > 200:
		return fmt.Errorf("audit: type %q: use lowercase words joined with dots", e.Type)
	case e.Result != Success && e.Result != Failure:
		return fmt.Errorf("audit: %s: result must be success or failure, got %q", e.Type, e.Result)
	case e.Actor.Type == "":
		return fmt.Errorf("audit: %s: no actor: set Event.Actor or use WithSubject", e.Type)
	case e.Actor.ID == "" && (e.Actor.Type == ActorUser || e.Actor.Type == ActorServiceAccount):
		return fmt.Errorf("audit: %s: actor %s has no ID", e.Type, e.Actor.Type)
	case e.Impersonation && e.Act == nil:
		return fmt.Errorf("audit: %s: impersonation without act", e.Type)
	}
	return nil
}

// Sink はイベントの出力先。並行に呼ばれる。エラーは、受け付けなかったこと。
type Sink interface {
	Write(ctx context.Context, e Event) error
}

// Recorder は、1 つのサービスの操作ログを Sink に出す。並行に使える。
type Recorder struct {
	service string
	sink    Sink
	now     func() time.Time
}

// New は Recorder を作る。service はサービスの名前（例：sales）で、全サービスで重ならないものにする。
func New(service string, sink Sink) (*Recorder, error) {
	if !serviceRE.MatchString(service) {
		return nil, fmt.Errorf("audit: service %q: use 1-64 lowercase letters, digits and ._-, starting with a letter", service)
	}
	if sink == nil {
		return nil, errors.New("audit: a sink is required")
	}
	return &Recorder{service: service, sink: sink, now: time.Now}, nil
}

// Record は e の空いた項目を埋めて出す。エラーなら出ていないので、操作を止めるか通すかは呼び出し側が決める。
//
// e.Actor があれば、e.Subject をそのまま使い、ctx の Subject とは混ぜない（別の人の sid や Org が付くのを防ぐ）。
func (r *Recorder) Record(ctx context.Context, e Event) error {
	if e.Actor == (Actor{}) {
		if e.Subject != (Subject{}) {
			return fmt.Errorf("audit: %s: the subject has no actor", e.Type)
		}
		e.Subject, _ = SubjectFrom(ctx)
	}
	e.Version, e.Service = SchemaVersion, r.service
	if e.ID == "" {
		e.ID = "evt_" + rand.Text()
	}
	if e.Time.IsZero() {
		e.Time = r.now()
	}
	e.Time = e.Time.UTC()
	if e.TraceID == "" {
		e.TraceID = trace.ID(ctx)
	}
	if err := e.validate(); err != nil {
		return err
	}
	return r.sink.Write(ctx, e)
}

type subjectKey struct{}

// WithSubject は、この要求の主体を ctx に入れる。以後 Record は、主体を書かないイベントにこれを付ける。
func WithSubject(ctx context.Context, s Subject) context.Context {
	return context.WithValue(ctx, subjectKey{}, s)
}

// SubjectFrom は WithSubject で入れた主体を返す。
func SubjectFrom(ctx context.Context) (Subject, bool) {
	s, ok := ctx.Value(subjectKey{}).(Subject)
	return s, ok
}
