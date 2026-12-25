package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

type RateLimiter struct {
	Count int
	Reset time.Time
}

type Auth struct {
	AccountID string
	Expires   time.Time
}

type TransportPacket struct {
	Version           uint8  `json:"version"`
	PacketID          string `json:"packet_id"`
	ReceiverAccountID string `json:"receiver_account_id"`
	PacketType        string `json:"packet_type"`
	Payload           string `json:"payload"`
}

const (
	PacketSize        = 256 * 1024 // 256 KB
	PacketsPerAccount = 1000
	MaxNumbers        = 10000
	MaxHeader         = 16 * 1024

	MaxStorageBytes = 32 * 1024 * 1024
	MaxTotalPackets = 4096

	PacketTTL = 24 * time.Hour

	MaxBatchPackets = 32
	MaxBatchBytes   = 2 * 1024 * 1024

	MaxRateEntry = 4096

	MaxConcurrReq = 16
)

var (
	mutex        sync.Mutex
	rateMutex    sync.Mutex
	packets      = make(map[string][]TransportPacket)
	identy       = make(map[string]Auth)
	packetIndex  = make(map[string]TransportPacket)
	PostRate     = make(map[string]RateLimiter)
	GetRate      = make(map[string]RateLimiter)
	DelRate      = make(map[string]RateLimiter)
	NumbRate     = make(map[string]RateLimiter)
	packetExp    = make(map[string]time.Time)
	StorageBytes int64
)

// func RateStoreCleaner(store map[string]RateLimiter, now time.Time) {
// 	for id, rater := range store {
// 		if now.After(rater.Reset) {
// 			delete(store, id)
// 		}
// 	}
// }

func packetSize(packet TransportPacket) int64 {
	return int64(len(packet.PacketID) + len(packet.ReceiverAccountID) + len(packet.PacketType) + len(packet.Payload) + 1)
}

func removePacket(packetID string) {
	packet, exists := packetIndex[packetID]

	if !exists {
		return
	}

	StorageBytes -= packetSize(packet)
	delete(packetIndex, packetID)
	delete(packetExp, packetID)
}

func limitConcurrRequests(next http.Handler) http.Handler {
	sem := make(chan struct{}, MaxConcurrReq)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case sem <- struct{}{}:
			defer func() {
				<-sem
			}()

			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Retru after", "1")
			http.Error(w, "Server is busy", http.StatusServiceUnavailable)

		}
	})
}

func CleanerLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)

	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			now := time.Now()

			mutex.Lock()

			for numb, auth := range identy {
				if now.After(auth.Expires) {
					delete(identy, numb)
				}
			}

			mutex.Unlock()

			rateMutex.Lock()

			stores := []map[string]RateLimiter{NumbRate, PostRate, GetRate, DelRate}

			for _, store := range stores {
				for id, rater := range store {
					if !now.Before(rater.Reset) {
						delete(store, id)
					}
				}
			}

			rateMutex.Unlock()

			CleanerExpiredPackets(now)

		case <-ctx.Done():
			log.Println("Clean stop")
			return

		}
	}
}

func CleanExp(accountID string, now time.Time) {
	queue := packets[accountID]
	filtered := queue[:0]

	for _, packet := range queue {
		expires, exists := packetExp[packet.PacketID]

		if exists && !now.Before(expires) {
			removePacket(packet.PacketID)

			log.Printf("Packet expired: %s", packet.PacketID)

			continue
		}

		filtered = append(filtered, packet)
	}

	clear(queue[len(filtered):])

	if len(filtered) == 0 {
		delete(packets, accountID)
	} else {
		packets[accountID] = filtered
	}

}

func CleanerExpiredPackets(now time.Time) {
	mutex.Lock()
	defer mutex.Unlock()

	for accountID := range packets {
		CleanExp(accountID, now)
	}

}

func encodePacketBatch(batch []TransportPacket) ([]byte, error) {
	var resp bytes.Buffer

	resp.WriteByte('[')

	for i, packet := range batch {
		encoded, err := json.Marshal(packet)
		if err != nil {
			return nil, err
		}

		size := resp.Len() + len(encoded) + 1
		if i > 0 {
			size++
		}

		if size > MaxBatchBytes {
			if i == 0 {
				return nil, fmt.Errorf("packet exceeds batch size limit")
			}
			break
		}

		if i > 0 {
			resp.WriteByte(',')
		}

		resp.Write(encoded)
	}

	resp.WriteByte(']')
	return resp.Bytes(), nil
}

func AllowRequest(store map[string]RateLimiter, key string, limit int, window time.Duration) bool {
	rateMutex.Lock()
	defer rateMutex.Unlock()

	now := time.Now()

	// for id, rater := range store {
	// 	if now.After(rater.Reset) {
	// 		delete(store, id)
	// 	}
	// }

	rater, exists := store[key]

	if !exists {
		if len(store) > MaxRateEntry {
			return false
		}

		store[key] = RateLimiter{Count: 1, Reset: now.Add(window)}

		return true
	}

	if !now.Before(rater.Reset) {
		store[key] = RateLimiter{Count: 1, Reset: now.Add(window)}
		return true
	}

	if rater.Count >= limit {
		return false
	}

	rater.Count++
	store[key] = rater

	return true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)

	if err != nil {
		return r.RemoteAddr
	}

	peerIP := net.ParseIP(host)

	if peerIP != nil && peerIP.IsLoopback() {
		forwardedIP := net.ParseIP(r.Header.Get("X-Sky-Client-IP"))

		if forwardedIP != nil {
			return forwardedIP.String()
		}
	}

	return host
}

func main() {
	// go CleanerLoop()

	listenAddr := os.Getenv("SKY_LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8080"
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/packets", packetsHandler)
	mux.HandleFunc("/packets/", packetHandler)
	mux.HandleFunc("/auth/verification", HandlerAuth)

	cleanCtx, stopClean := context.WithCancel(context.Background())

	go CleanerLoop(cleanCtx)

	server := &http.Server{
		Addr:              listenAddr,
		Handler:           limitConcurrRequests(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    MaxHeader,
	}

	serverErrors := make(chan error, 1)

	go func() {
		log.Printf("Sky relay listening on %s", listenAddr)
		serverErrors <- server.ListenAndServe()
	}()

	signalCtx, stopSignal := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignal()

	select {
	case <-signalCtx.Done():
		log.Println("Shutdown signal received!")
	case err := <-serverErrors:
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
		return
	}

	stopClean()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	log.Println("Shutting down server...")

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("Shutdown failed: %v", err)

		if closeErr := server.Close(); closeErr != nil {
			log.Printf("Close failed: %v", closeErr)
		}
	}

	log.Println("Sky stopped")
}

func packetsHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		handlePostPacket(w, r)
	case http.MethodGet:
		handleGetPackets(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func HandlerAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "invalid method", http.StatusMethodNotAllowed)
		return
	}

	ip := clientIP(r)

	if !AllowRequest(NumbRate, ip, 120, time.Minute) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}

	accountID := r.URL.Query().Get("account_id")
	if accountID == "" {
		http.Error(w, "account_id is required", http.StatusBadRequest)
		return
	}

	randomBytes := make([]byte, 32)

	if _, err := rand.Read(randomBytes); err != nil {
		http.Error(w, "failed to generate random number", http.StatusInternalServerError)
		return
	}

	numb := base64.StdEncoding.EncodeToString(randomBytes)
	mutex.Lock()

	now := time.Now()
	for number, auth := range identy {
		if now.After(auth.Expires) {
			delete(identy, number)
		}
	}

	if len(identy) >= MaxNumbers {
		mutex.Unlock()

		http.Error(w, "Too large active numbers", http.StatusTooManyRequests)

		return
	}

	identy[numb] = Auth{
		AccountID: accountID,
		Expires:   time.Now().Add(30 * time.Second),
	}

	mutex.Unlock()

	w.Header().Set("Content-Type", "application/json")

	//json.NewEncoder(w).Encode(map[string]string {
	//	"Number" : numb,
	//	})
	jsonbytes, err := json.Marshal(map[string]string{"number": numb})
	if err != nil {
		http.Error(w, "failed to marshal json", http.StatusInternalServerError)
		return
	}
	w.Write(jsonbytes)

}

func authorize(accountID string, publicKey string, number string, signature string, r *http.Request, body []byte) error {
	mutex.Lock()
	auth, exists := identy[number]
	if exists {
		delete(identy, number)
	}
	mutex.Unlock()

	if !exists {
		return fmt.Errorf("number not found!")
	}

	if time.Now().After(auth.Expires) {
		return fmt.Errorf("auth expired!")
	}

	if auth.AccountID != accountID {
		return fmt.Errorf("Account id doesn't match!")
	}

	publicKeyBytes, err := base64.StdEncoding.DecodeString(publicKey)

	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	if len(publicKeyBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("Public key has wrong size!")
	}

	hash := sha256.Sum256(publicKeyBytes)
	expectedID := base64.StdEncoding.EncodeToString(hash[:16])

	if expectedID != accountID {
		return fmt.Errorf("Public key has wrong account id!")
	}

	signBytes, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("invalid signature: %w", err)
	}
	if len(signBytes) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature size!")
	}

	bodyHash := sha256.Sum256(body)
	authMessage := fmt.Sprintf("sky-relay-auth-v2\n%s\n%s\n%s\n%s\n%x", number, r.Method, r.URL.Path, accountID, bodyHash)

	if !ed25519.Verify(ed25519.PublicKey(publicKeyBytes), []byte(authMessage), signBytes) {
		return fmt.Errorf("invalid signature!")
	}

	return nil

}

func packetHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "invalid method", http.StatusMethodNotAllowed)
		return
	}

	packetID := strings.TrimPrefix(r.URL.Path, "/packets/")
	accountID := r.URL.Query().Get("account_id")

	if packetID == "" || accountID == "" {
		http.Error(w, "packet_id and account_id is reqired", http.StatusBadRequest)
		return
	}

	publicKey := r.Header.Get("X-Public-Key")
	number := r.Header.Get("X-Number")
	sign := r.Header.Get("X-Signature")

	if err := authorize(accountID, publicKey, number, sign, r, nil); err != nil {
		log.Println("DELETE auth failed: ", err)

		http.Error(w, "unauthorized", http.StatusUnauthorized)

		return
	}

	if !AllowRequest(DelRate, accountID, 60, time.Minute) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)

		return
	}

	mutex.Lock()
	defer mutex.Unlock()

	queue := packets[accountID]

	filtered := make([]TransportPacket, 0, len(queue))

	found := false

	for _, packet := range queue {
		if packet.PacketID == packetID {
			found = true
			continue
		}

		filtered = append(filtered, packet)
	}

	if !found {
		http.Error(w, "not found correct packets", http.StatusNotFound)
		return
	}

	// delete(packetIndex, packetID)
	removePacket(packetID)

	if len(filtered) == 0 {
		delete(packets, accountID)
	} else {
		packets[accountID] = filtered
	}

	w.WriteHeader(http.StatusNoContent)
}

func handlePostPacket(w http.ResponseWriter, r *http.Request) {
	accountID := r.Header.Get("X-Account-ID")
	publicKey := r.Header.Get("X-Public-Key")
	numb := r.Header.Get("X-Number")
	sign := r.Header.Get("X-Signature")

	r.Body = http.MaxBytesReader(w, r.Body, PacketSize)

	body, err := io.ReadAll(r.Body)

	if err != nil {
		http.Error(w, "invalid or too large body", http.StatusBadRequest)

		return
	}

	if err := authorize(accountID, publicKey, numb, sign, r, body); err != nil {
		log.Println("POST auth failed: ", err)

		http.Error(w, "unauthorized", http.StatusUnauthorized)

		return
	}

	if !AllowRequest(PostRate, accountID, 60, time.Minute) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)

		return
	}

	var packet TransportPacket

	if err := json.Unmarshal(body, &packet); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	if packet.Version != 1 {
		http.Error(w, "Unsupported version", http.StatusBadRequest)
		return
	}

	if packet.PacketID == "" || packet.ReceiverAccountID == "" || packet.PacketType == "" || packet.Payload == "" {
		http.Error(w, "invalid packet", http.StatusBadRequest)
		return
	}

	if len(packet.PacketID) > 64 || len(packet.ReceiverAccountID) > 128 || len(packet.PacketType) > 32 {
		http.Error(w, "invalid packet field size", http.StatusBadRequest)
		return
	}
	mutex.Lock()
	defer mutex.Unlock()

	now := time.Now()

	if existing, exists := packetIndex[packet.PacketID]; exists {
		if expires, ok := packetExp[packet.PacketID]; ok && !now.Before(expires) {
			CleanExp(existing.ReceiverAccountID, now)
		}
	}
	CleanExp(packet.ReceiverAccountID, now)

	if existing, exists := packetIndex[packet.PacketID]; exists {
		if existing == packet {
			w.WriteHeader(http.StatusOK)
			return
		}

		http.Error(w, "packet_id already exists!", http.StatusConflict)
		return
	}

	queue := packets[packet.ReceiverAccountID]

	if len(queue) >= PacketsPerAccount {
		http.Error(w, "receiver queue is full", http.StatusTooManyRequests)
		return
	}

	size := packetSize(packet)

	if len(packetIndex) >= MaxTotalPackets || StorageBytes+size > MaxStorageBytes {
		http.Error(w, "relay storage is full", http.StatusServiceUnavailable)

		return
	}

	packets[packet.ReceiverAccountID] = append(queue, packet)
	packetIndex[packet.PacketID] = packet

	StorageBytes += size

	packetExp[packet.PacketID] = now.Add(PacketTTL)

	w.WriteHeader(http.StatusCreated)
}

func handleGetPackets(w http.ResponseWriter, r *http.Request) {
	accountID := r.URL.Query().Get("account_id")

	if accountID == "" {
		http.Error(w, "account_id is required!", http.StatusBadRequest)
		return
	}

	publicKey := r.Header.Get("X-Public-Key")
	numb := r.Header.Get("X-Number")
	sign := r.Header.Get("X-Signature")

	if err := authorize(accountID, publicKey, numb, sign, r, nil); err != nil {
		log.Println("auth is failed: ", err)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if !AllowRequest(GetRate, accountID, 60, time.Minute) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)

		return
	}

	mutex.Lock()

	CleanExp(accountID, time.Now())

	queue := packets[accountID]
	count := min(len(queue), MaxBatchPackets)

	batch := append([]TransportPacket{}, queue[:count]...)

	mutex.Unlock()

	responce, err := encodePacketBatch(batch)
	if err != nil {
		log.Printf("Failed to encode batch: %v", err)

		http.Error(w, "failed to encode responce", http.StatusInternalServerError)

		return
	}
	// if packet == nil {
	// 	packet = []TransportPacket{}
	// }

	w.Header().Set("Content-Type", "application/json")

	if _, err := w.Write(responce); err != nil {
		log.Printf("Failed to write response: %v", err)
	}

}
