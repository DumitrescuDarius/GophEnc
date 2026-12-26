package compact

import (
	"math/rand"
	"testing"
)

func TestArithmeticCoderRoundTripAndFlush(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	totalIdealBits := 0.0
	totalActualBytes := 0
	const trials = 5000

	for tr := 0; tr < trials; tr++ {
		nSyms := rng.Intn(40)
		type step struct {
			kind  int
			val   uint32
			param uint32
			w     []uint32
		}
		steps := make([]step, nSyms)
		enc := newACEncoder()
		dry := newACDryEncoder()

		for i := 0; i < nSyms; i++ {
			k := rng.Intn(4)
			switch k {
			case 0: // bit
				p := uint16(1 + rng.Intn(acScale-1))
				b := rng.Intn(2) == 1
				var v uint32
				if b {
					v = 1
				}
				steps[i] = step{kind: 0, val: v, param: uint32(p)}
				enc.putBit(b, p)
				dry.putBit(b, p)
			case 1: // uniform
				n := uint32(1 + rng.Intn(200))
				v := uint32(rng.Intn(int(n)))
				steps[i] = step{kind: 1, val: v, param: n}
				enc.putUniform(v, n)
				dry.putUniform(v, n)
			case 2: // weights (including zeros and large weights)
				m := 2 + rng.Intn(16)
				w := make([]uint32, m)
				var nonzero []int
				for j := 0; j < m; j++ {
					if rng.Intn(3) != 0 {
						w[j] = uint32(1 + rng.Intn(5000))
						nonzero = append(nonzero, j)
					}
				}
				if len(nonzero) == 0 {
					w[0] = 1
					nonzero = []int{0}
				}
				sym := nonzero[rng.Intn(len(nonzero))]
				steps[i] = step{kind: 2, val: uint32(sym), w: w}
				enc.putWeights(sym, w)
				dry.putWeights(sym, w)
			case 3: // extreme probs (near 0 or 1, triggers E3 underflow heavily)
				p := uint16(1)
				if rng.Intn(2) == 0 {
					p = acScale - 1
				} else if rng.Intn(2) == 0 {
					p = acScale / 2
				}
				b := rng.Intn(2) == 1
				var v uint32
				if b {
					v = 1
				}
				steps[i] = step{kind: 0, val: v, param: uint32(p)}
				enc.putBit(b, p)
				dry.putBit(b, p)
			}
		}

		out := enc.finish()
		totalIdealBits += dry.dryBits
		totalActualBytes += len(out)

		dec := newACDecoder(out)
		for i, s := range steps {
			switch s.kind {
			case 0:
				got := dec.getBit(uint16(s.param))
				want := s.val == 1
				if got != want {
					t.Fatalf("trial %d step %d: bit got %v want %v", tr, i, got, want)
				}
			case 1:
				got := dec.getUniform(s.param)
				if got != s.val {
					t.Fatalf("trial %d step %d: uniform(%d) got %d want %d", tr, i, s.param, got, s.val)
				}
			case 2:
				got := dec.getWeights(s.w)
				if uint32(got) != s.val {
					t.Fatalf("trial %d step %d: weights got %d want %d", tr, i, got, s.val)
				}
			}
		}
	}

	avgFlush := (float64(totalActualBytes) - totalIdealBits/8.0) / float64(trials)
	t.Logf("AC %d random trials passed 100%%! Avg flush overhead = %.3f B/stream (vs 2.48 B/stream rANS!)", trials, avgFlush)
}
