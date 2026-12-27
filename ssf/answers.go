package ssf

import (
	"context"
	"errors"

	"github.com/imohiyoko/imohiyoko-go/audit"
	"github.com/imohiyoko/imohiyoko-go/usage/baseline"
)

// Answers は IAM で本人が答えた結果を検知に入れる。「自分だ」（LOW、user_confirmed）なら保留の分をいつもの値に入れて
// 強さを戻し、その結果をまとめと同じ出力に書く。「自分ではない」（HIGH、user_denied）なら保留の分を捨てる。
// どちらも IAM には送り返さない（IAM の答えで動いた結果を送ると往復になる。mdm の ADR 0021）。本人の答え以外の risk-level-change は使わない。
func Answers(d *baseline.Detector, write func(context.Context, baseline.Finding) error) func(context.Context, RiskSignal) error {
	return func(ctx context.Context, s RiskSignal) error {
		if s.Initiator != "user" {
			return nil
		}
		actor := audit.Actor{Type: audit.ActorUser, ID: s.Subject}
		switch {
		case s.Level == "LOW" && s.Reason == "user_confirmed":
			f, err := d.Confirm(ctx, actor, s.At)
			if err != nil || f == nil {
				return err
			}
			return write(ctx, *f)
		case s.Level == "HIGH" && s.Reason == "user_denied":
			return d.Reject(ctx, actor)
		}
		return nil
	}
}

// RiskNotifier は、使い方の変化（usage/baseline の Finding）の強さが変わったら、CAEP の risk-level-change を enqueue に渡す
// （baseline.Sink の OnFinding につなぐ。mdm の ADR 0020）。iss は主体の IAM の issuer。
// IAM の人（audit.ActorUser）だけを送り、サービスアカウントや鍵は送らない。強さが変わらない知らせ（同じ水準の別の理由）も送らない。
// adder があれば、強さを上げた人を IAM のストリームの対象に足し、本人の答えを受けられるようにする（足せなくても知らせは送る）。
func RiskNotifier(iss string, enqueue func(context.Context, RiskChange) error, adder *SubjectAdder) func(context.Context, baseline.Finding) error {
	return func(ctx context.Context, f baseline.Finding) error {
		if f.Actor.Type != audit.ActorUser || f.Level == f.Previous {
			return nil
		}
		var err error
		if adder != nil && f.Level > baseline.Low {
			err = adder.Add(ctx, f.Actor.ID) // 次の変化でまた足す
		}
		return errors.Join(err, enqueue(ctx, RiskChange{Issuer: iss, Subject: f.Actor.ID, Event: baseline.CAEP(f)}))
	}
}
