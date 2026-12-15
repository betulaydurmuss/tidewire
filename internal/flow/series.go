package flow

import "time"

// series keeps at most max points. When it fills up it drops every other
// point and from then on keeps one point in stride, so a long flow is
// thinned evenly instead of cut off.
type series[T any] struct {
	pts    []T
	max    int
	stride int
	skip   int
}

func newSeries[T any](n int) series[T] {
	return series[T]{max: max(n, 2), stride: 1}
}

func (s *series[T]) add(p T) {
	if s.skip > 0 {
		s.skip--
		return
	}
	s.pts = append(s.pts, p)
	s.skip = s.stride - 1
	if len(s.pts) >= s.max {
		kept := s.pts[:0]
		for i := 0; i < len(s.pts); i += 2 {
			kept = append(kept, s.pts[i])
		}
		s.pts = kept
		s.stride *= 2
		s.skip = s.stride - 1
	}
}

// Points returns the kept points. The slice is owned by the series.
func (s *series[T]) Points() []T { return s.pts }

// throughput sums payload bytes into buckets that start at 100ms and widen
// as the capture grows, so the count of buckets stays bounded.
type throughput struct {
	width   time.Duration
	buckets []int64
}

const maxBuckets = 2048

func (t *throughput) add(at time.Duration, n int64) {
	if t.width == 0 {
		t.width = 100 * time.Millisecond
	}
	if at < 0 {
		at = 0
	}
	i := int(at / t.width)
	for i >= maxBuckets {
		merged := t.buckets[:0]
		for j := 0; j < len(t.buckets); j += 2 {
			v := t.buckets[j]
			if j+1 < len(t.buckets) {
				v += t.buckets[j+1]
			}
			merged = append(merged, v)
		}
		t.buckets = merged
		t.width *= 2
		i = int(at / t.width)
	}
	for len(t.buckets) <= i {
		t.buckets = append(t.buckets, 0)
	}
	t.buckets[i] += n
}
