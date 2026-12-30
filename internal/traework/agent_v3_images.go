package traework

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"wild-work/internal/auth"
)

// agent-v3 图片上传链路（移植自面板 internal/upstream/agent_v3_images.go）：
//
//  1. POST {agentBase}/api/ide/v1/get_resource_upload_url
//     {"targets":["<uuid>.<ext>"],"biz_type":"image"}
//     → {session_key, store_infos:[{auth, store_uri}], upload_hosts, override_resource_id?}
//  2. PUT <upload_host>/<store_uri> 原始字节，头 Authorization / Content-CRC32(%08x) / Content-Type
//  3. POST {agentBase}/api/ide/v1/commit_resource_upload_result
//     {"oids":[store_uri],"success_oids":[store_uri],"session_key":...,"biz_type":"image"}
//     （best-effort：失败不影响已上传对象）
//
// image_id = override_resource_id || store_uri；按 (uid, sha256(data)) 缓存，重试/后续轮次不重传。
// 图片只在 agent-v3 的「当前轮」上附带：历史轮次留占位符，老图不重传。
const (
	// EpGetUploadURL 申请图片上传地址（POST，明文 JSON）。
	EpGetUploadURL = "/api/ide/v1/get_resource_upload_url"
	// EpCommitUpload 提交上传结果（POST，明文 JSON，best-effort）。
	EpCommitUpload = "/api/ide/v1/commit_resource_upload_result"

	// AgentV3MaxImageBytes 单图原始字节上限（8MiB）。
	AgentV3MaxImageBytes = 8 << 20
	// AgentV3MaxTotalImageBytes 单请求图片总字节上限（20MiB）。
	AgentV3MaxTotalImageBytes = 20 << 20

	// HistoricalImagePlaceholder 历史轮次图片在 prompt 里的占位文本（不上传）。
	HistoricalImagePlaceholder = "[历史图片（早前轮次已发过，本轮未重新附上）]"
)

var av3ImageMIMEToExt = map[string]string{
	"image/png":  "png",
	"image/jpeg": "jpg",
	"image/webp": "webp",
	"image/gif":  "gif",
}

var av3DataURLPrefixRE = regexp.MustCompile(`^data:(image/(?:png|jpeg|webp|gif));base64$`)

// ParseInlineImage 解析内联 data URL（data:image/<png|jpeg|webp|gif>;base64,...）为原始字节。
// 远程 URL 不支持（agent-v3 只收内联 base64）；limit <= 0 用 AgentV3MaxImageBytes。
func ParseInlineImage(rawURL string, limit int) (data []byte, mime, ext string, err error) {
	if limit <= 0 {
		limit = AgentV3MaxImageBytes
	}
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return nil, "", "", agentV3Err("image_url.url must be a non-empty string")
	}
	if !strings.HasPrefix(s, "data:") {
		return nil, "", "", agentV3Err("agent-v3 images require inline base64 data URLs (data:image/png;base64,...); remote URLs are not supported")
	}
	header, encoded, ok := strings.Cut(s, ",")
	if !ok || encoded == "" {
		return nil, "", "", agentV3Err("invalid data URL in image")
	}
	m := av3DataURLPrefixRE.FindStringSubmatch(strings.ToLower(strings.TrimSpace(header)))
	if m == nil {
		return nil, "", "", agentV3Err("unsupported image data URL (png/jpeg/webp/gif base64 only)")
	}
	mime = m[1]
	ext = av3ImageMIMEToExt[mime]
	if len(encoded) > 4*((limit+2)/3) {
		return nil, "", "", agentV3Err("image size limit exceeded (%d bytes decoded)", limit)
	}
	data, derr := base64.StdEncoding.DecodeString(encoded)
	if derr != nil {
		if d2, e2 := base64.RawStdEncoding.DecodeString(encoded); e2 == nil {
			data, derr = d2, nil
		}
	}
	if derr != nil {
		return nil, "", "", agentV3Err("invalid base64 data in image")
	}
	if len(data) == 0 {
		return nil, "", "", agentV3Err("empty image")
	}
	if len(data) > limit {
		return nil, "", "", agentV3Err("image size limit exceeded (%d bytes decoded)", limit)
	}
	return data, mime, ext, nil
}

// UploadImage 用给定账号上传一张图片，返回 image_id（属该账号）。
// 上传失败的错误是运行时错误（调用方按请求级失败处理，不罚号）。
func (c *Client) UploadImage(a *auth.Auth, data []byte, mime string) (string, error) {
	if a == nil || len(data) == 0 {
		return "", fmt.Errorf("agent-v3 image upload: empty image or account")
	}
	mime = strings.ToLower(strings.TrimSpace(mime))
	ext, ok := av3ImageMIMEToExt[mime]
	if !ok {
		return "", fmt.Errorf("agent-v3 image upload: unsupported MIME %q", mime)
	}
	cacheKey := a.UID + ":" + lowerHexSHA256(data)
	if v := c.imageCacheGet(cacheKey); v != "" {
		return v, nil
	}
	base := c.t2Base()
	hdr := c.agentV3ImageHeaders(a)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1) 申请上传地址
	meta, err := c.av3PostJSON(ctx, base+EpGetUploadURL, map[string]any{
		"targets": []string{av3UUIDv4() + "." + ext}, "biz_type": "image",
	}, hdr)
	if err != nil {
		return "", fmt.Errorf("agent-v3 image upload URL request failed: %w", err)
	}
	info := av3UnwrapUploadEnvelope(meta)
	store := map[string]any{}
	if stores, ok := info["store_infos"].([]any); ok && len(stores) > 0 {
		if s0, ok := stores[0].(map[string]any); ok {
			store = s0
		}
	}
	storeURI := agentV3FirstNonEmpty(agentV3Str(store["store_uri"]), agentV3Str(store["storeUri"]))
	authz := agentV3FirstNonEmpty(agentV3Str(store["auth"]), agentV3Str(store["Authorization"]))
	sessionKey := agentV3FirstNonEmpty(agentV3Str(info["session_key"]), agentV3Str(info["sessionKey"]))
	override := agentV3FirstNonEmpty(agentV3Str(store["override_resource_id"]), agentV3Str(store["overrideResourceId"]), av3FindOverrideID(info))
	if storeURI == "" {
		return "", fmt.Errorf("agent-v3 image upload: response has no store_uri")
	}
	putURL := storeURI
	if !strings.HasPrefix(storeURI, "http://") && !strings.HasPrefix(storeURI, "https://") {
		host := av3FirstUploadHost(info["upload_hosts"])
		if host == "" {
			host = av3FirstUploadHost(info["uploadHosts"])
		}
		if host == "" {
			return "", fmt.Errorf("agent-v3 image upload: response has no upload_hosts")
		}
		if !strings.Contains(host, "://") {
			host = "https://" + host
		}
		putURL = strings.TrimRight(host, "/") + "/" + strings.TrimLeft(storeURI, "/")
	}

	// 2) PUT 原始字节（Authorization 来自第一步的 store_infos[0].auth）
	putReq, rerr := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(data))
	if rerr != nil {
		return "", fmt.Errorf("agent-v3 image upload PUT: %w", rerr)
	}
	putReq.Header.Set("Authorization", authz)
	putReq.Header.Set("Content-CRC32", fmt.Sprintf("%08x", crc32.ChecksumIEEE(data)))
	putReq.Header.Set("Content-Type", mime)
	putResp, perr := c.HTTP.Do(putReq)
	if perr != nil {
		return "", fmt.Errorf("agent-v3 image upload failed: %w", perr)
	}
	raw, _ := io.ReadAll(io.LimitReader(putResp.Body, 512))
	putResp.Body.Close()
	if putResp.StatusCode < 200 || putResp.StatusCode >= 300 {
		return "", fmt.Errorf("agent-v3 image upload failed: HTTP %d %s", putResp.StatusCode, truncate(string(raw), 160))
	}

	// 3) commit（best-effort：失败不掩盖已成功的 PUT）
	if committed, cerr := c.av3PostJSON(ctx, base+EpCommitUpload, map[string]any{
		"oids": []string{storeURI}, "success_oids": []string{storeURI},
		"session_key": sessionKey, "biz_type": "image",
	}, hdr); cerr == nil {
		if v := av3FindOverrideID(committed); v != "" {
			override = v
		}
	}
	imageID := override
	if imageID == "" {
		imageID = storeURI
	}
	c.imageCachePut(cacheKey, imageID)
	return imageID, nil
}

// agentV3ImageHeaders 上传/申请接口用头：同 create_agent_task 的头集（不带 X-Request-Pin/At，
// 明文 JSON），Accept 改 application/json。
func (c *Client) agentV3ImageHeaders(a *auth.Auth) http.Header {
	h := BuildAgentV3Headers(a, "", "")
	h.Set("Accept", "application/json")
	applyT2DeviceNormalization(h)
	return h
}

func (c *Client) av3PostJSON(ctx context.Context, url string, payload any, hdr http.Header) (map[string]any, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if rerr != nil {
		return nil, rerr
	}
	req.Header = hdr.Clone()
	resp, derr := c.HTTP.Do(req)
	if derr != nil {
		return nil, derr
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d %s", resp.StatusCode, truncate(string(raw), 200))
	}
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	var out map[string]any
	if jerr := json.Unmarshal(raw, &out); jerr != nil {
		return map[string]any{}, nil
	}
	return out, nil
}

// av3UnwrapUploadEnvelope 上传地址响应可能包在 Result/result/data/Data 里，剥到带 store_infos 的那层。
func av3UnwrapUploadEnvelope(obj map[string]any) map[string]any {
	if obj == nil {
		return map[string]any{}
	}
	for _, key := range []string{"Result", "result", "data", "Data"} {
		inner, ok := obj[key].(map[string]any)
		if !ok {
			continue
		}
		if inner["store_infos"] != nil || inner["upload_hosts"] != nil || inner["success_oids"] != nil ||
			inner["override_resource_id"] != nil || inner["overrideResourceId"] != nil ||
			inner["uploadHosts"] != nil || inner["session_key"] != nil || inner["sessionKey"] != nil {
			return inner
		}
	}
	return obj
}

func av3FirstUploadHost(v any) string {
	switch h := v.(type) {
	case string:
		return strings.TrimSpace(h)
	case []any:
		for _, it := range h {
			switch x := it.(type) {
			case string:
				if strings.TrimSpace(x) != "" {
					return strings.TrimSpace(x)
				}
			case map[string]any:
				for _, k := range []string{"host", "url", "upload_host", "domain"} {
					if s := agentV3Str(x[k]); strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
	}
	return ""
}

func av3FindOverrideID(v any) string {
	switch x := v.(type) {
	case map[string]any:
		for _, k := range []string{"override_resource_id", "overrideResourceId"} {
			if s := strings.TrimSpace(agentV3Str(x[k])); s != "" {
				return s
			}
		}
		for _, vv := range x {
			if s := av3FindOverrideID(vv); s != "" {
				return s
			}
		}
	case []any:
		for _, vv := range x {
			if s := av3FindOverrideID(vv); s != "" {
				return s
			}
		}
	}
	return ""
}

func lowerHexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// imageCacheGet / imageCachePut：按 (uid, sha256) 缓存已上传的 image_id（有界，写满清表）。
func (c *Client) imageCacheGet(key string) string {
	c.imgMu.Lock()
	defer c.imgMu.Unlock()
	if c.imgCache == nil {
		return ""
	}
	return c.imgCache[key]
}

func (c *Client) imageCachePut(key, val string) {
	c.imgMu.Lock()
	defer c.imgMu.Unlock()
	if c.imgCache == nil {
		c.imgCache = make(map[string]string, 16)
	}
	if len(c.imgCache) >= 512 {
		for k := range c.imgCache { // 写满就清表（低频动作，够用）
			delete(c.imgCache, k)
			if len(c.imgCache) < 256 {
				break
			}
		}
	}
	c.imgCache[key] = val
}
