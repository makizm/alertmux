// Package bus is the in-process event bus feeding the SSE stream and the stdout log.
//
//   - "message" (store.MessageRow): a message was accepted or its status changed
//   - "event"   (store.EventRow):   a system event was logged
//   - "status"  (smtpd.Status):     listener health changed
package bus

import "sync"

type Event struct {
	Type string
	Data any
}

type Bus struct {
	mu   sync.Mutex
	subs map[chan Event]struct{}
}

func New() *Bus { return &Bus{subs: map[chan Event]struct{}{}} }

// Publish delivers to every subscriber without blocking; a subscriber whose buffer is full misses the event.
func (b *Bus) Publish(typ string, data any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- Event{Type: typ, Data: data}:
		default:
		}
	}
}

// Subscribe returns a channel of events and a function that unsubscribes and closes it.
func (b *Bus) Subscribe(buffer int) (<-chan Event, func()) {
	ch := make(chan Event, buffer)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, ch)
			b.mu.Unlock()
			close(ch)
		})
	}
}
