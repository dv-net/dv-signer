package policy

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/storage"
)

// RateLimitError: the refund slot of the key is busy until Until; retry then.
type RateLimitError struct {
	Until time.Time
}

func (e *RateLimitError) Error() string {
	return "refund rate limited until " + e.Until.UTC().Format(time.RFC3339)
}

func refundLastKey(keyID string) string { return storage.PrefixRefund + keyID + "/last" }
func refundReqKey(keyID, requestID string) string {
	return storage.PrefixRefund + keyID + "/r/" + requestID
}

// UseRefundSlot takes the refund slot of a key for requestID.
func (s *Service) UseRefundSlot(ctx context.Context, keyID, requestID, binding string) error {
	if requestID == "" || len(requestID) > maxRequestIDLen {
		return Deny("refund.no_request_id", "a refund needs ctx.request_id of 1..%d bytes", maxRequestIDLen)
	}
	if binding == "" {
		return errors.New("refund: empty binding")
	}

	var outcome error
	err := s.db.Update(func(tx *storage.Txn) error {
		bound, err := tx.Get(refundReqKey(keyID, requestID))
		switch {
		case err == nil:
			if string(bound) != binding {
				outcome = Deny("refund.already_used", "refund %q was already signed for another transaction", requestID)
				return nil
			}
			audit.Set(ctx, "refund", "same_transaction")
			return nil
		case !errors.Is(err, storage.ErrNotFound):
			return err
		}

		now := s.opts.Now()
		if raw, err := tx.Get(refundLastKey(keyID)); err == nil {
			last, err := strconv.ParseInt(string(raw), 10, 64)
			if err != nil {
				return fmt.Errorf("refund: decode last refund time: %w", err)
			}
			if until := time.Unix(last, 0).Add(s.opts.RefundInterval); now.Before(until) {
				outcome = &RateLimitError{Until: until}
				return nil
			}
		} else if !errors.Is(err, storage.ErrNotFound) {
			return err
		}

		if err := tx.Set(refundReqKey(keyID, requestID), []byte(binding)); err != nil {
			return err
		}
		return tx.Set(refundLastKey(keyID), []byte(strconv.FormatInt(now.Unix(), 10)))
	})
	if err != nil {
		return err
	}

	var rl *RateLimitError
	switch {
	case outcome == nil:
		audit.Set(ctx, "refund", "slot_used", "refund_binding", binding)
		s.log.Infow("refund without totp", "key_id", keyID, "request_id", requestID, "binding", binding)
	case errors.As(outcome, &rl):
		audit.Set(ctx, "refund", "rate_limited", "refund_retry_at", rl.Until.UTC().Format(time.RFC3339))
	}
	return outcome
}
