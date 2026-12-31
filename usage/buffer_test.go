package usage_test

import (
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authentication/v3/usage"
)

func TestBoundedLatestUse(t *testing.T) {
	if _, err := usage.New[string, string](0); err == nil {
		t.Fatal("zero capacity")
	}
	b, err := usage.New[string, string](1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100, 0)
	old := usage.Observation[string]{At: now, Data: "first"}
	latest := usage.Observation[string]{At: now.Add(time.Second), Data: "second"}
	b.Record("A", old)
	b.Record("B", latest)
	b.Record("A", latest)
	b.Record("A", usage.Observation[string]{At: latest.At, Data: "tie"})
	b.Record("A", old)
	batch := b.Take()
	if len(batch) != 1 || batch["A"] != latest {
		t.Fatalf("batch = %v", batch)
	}
	b.Record("B", old)
	b.Restore("A", batch["A"])
	if n, d := b.Stats(); n != 1 || d != 2 {
		t.Fatalf("pending=%d dropped=%d", n, d)
	}
	if got := b.Take(); len(got) != 1 || got["B"] != old {
		t.Fatalf("displaced admitted key: %v", got)
	}
}

func TestStopJoinsFailedWritesWithoutReopeningAdmission(t *testing.T) {
	b, err := usage.New[int, string](3)
	if err != nil {
		t.Fatal(err)
	}
	first := usage.Observation[string]{At: time.Unix(1, 0), Data: "old"}
	last := usage.Observation[string]{At: time.Unix(2, 0), Data: "new"}
	b.Record(1, first)
	b.Record(2, last)
	b.Record(3, first)
	batch := b.Take()
	b.Record(1, last)
	b.Record(2, first)
	b.Stop()
	b.Record(1, usage.Observation[string]{At: time.Unix(3, 0)})
	b.Record(4, last)
	b.Restore(1, batch[1])
	b.Restore(2, batch[2])
	got := b.Take()
	if len(got) != 2 || got[1] != last || got[2] != last {
		t.Fatalf("failed subset = %v", got)
	}
	if n, d := b.Stats(); n != 0 || d != 0 {
		t.Fatalf("pending=%d dropped=%d", n, d)
	}
}

func TestConcurrentWritesWhileBatchDetached(t *testing.T) {
	b, err := usage.New[int, int](1)
	if err != nil {
		t.Fatal(err)
	}
	b.Record(1, usage.Observation[int]{At: time.Unix(1, 0), Data: 1})
	batch := b.Take()
	var group sync.WaitGroup
	for i := 2; i <= 64; i++ {
		group.Go(func() {
			b.Record(1, usage.Observation[int]{At: time.Unix(int64(i), 0), Data: i})
			b.Restore(1, batch[1])
		})
	}
	group.Wait()
	if got := b.Take()[1]; got.Data != 64 || !got.At.Equal(time.Unix(64, 0)) {
		t.Fatalf("latest record = %v", got)
	}
}
