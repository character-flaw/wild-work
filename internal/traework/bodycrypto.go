// bodycrypto.go 客户端 masticate 请求体加密（agent-v3 create_agent_task）。
//
// 移植自 traework2api-panel/internal/upstream/bodycrypto.go：
//
//	body        = base64_std( nonce[12] || ciphertext || tag[16] )
//	key         = BASE_KEY[32]；key[0:8] ^= salt8
//	nonce       = random(12)
//	aad         = ascii(x-requested-at)      // 秒级 Unix 时间戳，与请求头同串
//	salt8       = x-request-pin              // 16 hex
//	AES-256-GCM(key, nonce, plaintext, aad)
package traework

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"
)

// masticateBaseKeyHex 客户端内置的请求体加密基密钥（32 字节）。
const masticateBaseKeyHex = "6195f24ca4d430f8a4833de7db8dac37d148a084e7464a351ffa68585c16b955"

var masticateBaseKey = func() []byte {
	b, err := hex.DecodeString(masticateBaseKeyHex)
	if err != nil || len(b) != 32 {
		panic("traework: invalid masticate base key")
	}
	return b
}()

// masticateKey 把 BASE_KEY 的前 8 字节与 salt 异或，得到本次请求的实际密钥。
func masticateKey(salt []byte) []byte {
	k := append([]byte(nil), masticateBaseKey...)
	for i := 0; i < 8 && i < len(salt); i++ {
		k[i] ^= salt[i]
	}
	return k
}

// EncryptChatBody 用客户端同款方案加密请求体。
// 返回的 body 是 base64 密文；pin 是 x-request-pin（16 hex salt）；requestedAt 是
// x-requested-at（Unix 秒，同时作 GCM 的 AAD）。三者必须配对使用。
func EncryptChatBody(plaintext []byte) (body, pin, requestedAt string, err error) {
	salt := make([]byte, 8)
	nonce := make([]byte, 12)
	if _, err = rand.Read(salt); err != nil {
		return "", "", "", err
	}
	if _, err = rand.Read(nonce); err != nil {
		return "", "", "", err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	return masticateSeal(plaintext, salt, nonce, ts)
}

// masticateSeal 是加密本体（salt / nonce / ts 可注入，供测试固定向量）。
func masticateSeal(plaintext, salt, nonce []byte, ts string) (body, pin, requestedAt string, err error) {
	block, err := aes.NewCipher(masticateKey(salt))
	if err != nil {
		return "", "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", "", err
	}
	ct := gcm.Seal(nil, nonce, plaintext, []byte(ts))
	blob := make([]byte, 0, len(nonce)+len(ct))
	blob = append(blob, nonce...)
	blob = append(blob, ct...)
	return base64.StdEncoding.EncodeToString(blob), hex.EncodeToString(salt), ts, nil
}

// DecryptChatBody 是 EncryptChatBody 的逆过程（测试与抓包比对用）。
func DecryptChatBody(bodyB64, pinHex, requestedAt string) ([]byte, error) {
	blob, err := base64.StdEncoding.DecodeString(bodyB64)
	if err != nil {
		return nil, err
	}
	if len(blob) < 12+16 {
		return nil, fmt.Errorf("masticate: body too short (%d)", len(blob))
	}
	salt, err := hex.DecodeString(pinHex)
	if err != nil {
		return nil, err
	}
	if len(salt) != 8 {
		return nil, fmt.Errorf("masticate: salt must be 8 bytes, got %d", len(salt))
	}
	block, err := aes.NewCipher(masticateKey(salt))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, ct := blob[:12], blob[12:]
	return gcm.Open(nil, nonce, ct, []byte(requestedAt))
}
