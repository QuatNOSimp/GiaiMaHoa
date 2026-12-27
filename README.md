# MP4 Analyzer & Recovery Tool — Phase 1 (MP4 Analyzer)

Công cụ CLI **chỉ đọc (read-only)** để phân tích tệp MP4 trên Windows 11: kiểm tra thông tin tệp,
chữ ký, cấu trúc container ISOBMFF, codec, dấu hiệu mã hoá/bảo vệ nội dung và tính toàn vẹn,
sau đó xuất báo cáo **JSON + TXT**.

> **Phase 1 KHÔNG**: sửa tệp gốc, ghi đè báo cáo, giải mã, dò khoá, brute-force, bypass DRM,
> hay gửi bất kỳ dữ liệu nào lên Internet. Mọi thao tác mở tệp đều ở chế độ `rb`.

## 1. Phạm vi Phase 1

- Phân tích một tệp do người dùng nhập (không hardcode tên/đường dẫn).
- 7 module phân tích + tổng hợp chẩn đoán + 2 định dạng báo cáo.
- Không có chức năng khôi phục/sửa chữa (dự kiến Phase 2).

## 2. Tính năng

| Module              | Nội dung                                                                                                                                |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| File Inspector      | tồn tại, quyền đọc, kích thước (B/KB/MB/GB), thời gian, SHA-256 **streaming**, tiến trình                                               |
| Signature Detector  | ISOBMFF/ftyp, MOV, Matroska, AVI, TS, HTML, JSON, text lỗi, dấu hiệu tải thiếu                                                          |
| MP4 Structure       | cây box (offset/size/header/parent/validity), extended-size, size=0, uuid, fMP4, giới hạn độ sâu & số box, **không đọc payload `mdat`** |
| FFprobe Analyzer    | `-v error -show_format -show_streams -of json`, chuẩn hoá stream/metadata                                                               |
| Codec Analyzer      | codec/profile/level/resolution/pix_fmt/fps/bit depth/color; audio; decoder có sẵn trong FFmpeg                                          |
| Encryption Detector | sinf/frma/schm/schi/tenc/senc/saiz/saio/pssh, SystemID DRM, entropy **phụ trợ**                                                         |
| Integrity Checker   | box lỗi/cắt, thiếu moov/mdat, đối chiếu duration, `ffmpeg -f null -` chỉ đọc, phân loại lỗi                                             |

## 3. Yêu cầu hệ thống

- Windows 11 (chạy được cả Linux/macOS), Python **3.11+** (cần `tomllib`).
- FFmpeg + FFprobe (tùy chọn nhưng khuyến nghị; thiếu thì module liên quan báo `SKIPPED`).
- CLI không cần thư viện Python bên thứ ba; cửa sổ kéo-thả cần `tkinterdnd2`
  (được cài bằng `requirements.txt`).

## 4. Cài Python

1. Tải Python 3.11+ tại python.org, chọn **Add python.exe to PATH**.
2. Kiểm tra: `python --version`.

## 5. Cài FFmpeg

Cách nhanh (Windows 11):

```powershell
winget install --id Gyan.FFmpeg
```

---

# PHASE 2 — VIDEO RECOVERY & DECRYPTION

## 15. Tổng quan Phase 2

Phase 2 nhận kết quả Phase 1, chọn phương án xử lý **dựa trên bằng chứng**, xử lý bằng
FFmpeg hoặc AES adapter, **kiểm tra đầu ra bắt buộc**, rồi mới công bố video và báo cáo.

## 16. Analyze khác Recover thế nào

|               | Analyze (Phase 1) | Recover (Phase 2)                            |
| ------------- | ----------------- | -------------------------------------------- |
| Ghi tệp video | Không             | Chỉ tạo tệp **mới** trong `output/recovered` |
| Sửa tệp gốc   | Không             | **Không bao giờ**                            |
| Cần FFmpeg    | Tùy chọn          | Bắt buộc để xử lý + kiểm tra                 |
| Đầu ra        | JSON/TXT          | Video (nếu đạt) + JSON/TXT recovery          |

## 17. Cấu hình giải mã

Chỉ giải mã khi có **đủ**: `scheme`, `specification_source` (tài liệu định dạng của người gửi),
`algorithm`, `mode`, khóa hợp lệ, IV/nonce, tag (GCM), `padding`, và layout byte chính xác.
Thiếu bất kỳ mục nào → công cụ **dừng**, in danh sách còn thiếu, không đoán.

## 18. Lưu khóa cục bộ an toàn

Ưu tiên biến môi trường:

```powershell
$env:MP4_SAMPLE_KEY = "<hex 32/48/64 ký tự>"
```

```cmd
set MP4_SAMPLE_KEY=<hex>
```

Hoặc `config/config.local.toml` (đã git-ignore). Khóa **không** hiện trên console, log,
JSON report, exception hay README. `key_hex` được khai báo `repr=False` và được đăng ký
vào bộ lọc redaction của logger.

## 19. Thuật toán hỗ trợ

AES-128/192/256 với **CBC**, **CTR**, **GCM** (thư viện `cryptography`).
**Không hỗ trợ ECB.** Không thử nhiều thuật toán/mode để "xem cái nào ra video".
GCM chỉ được coi là thành công khi **tag xác thực đúng**; tag sai → xóa ngay bản tạm.

## 20. Tham số bắt buộc theo mode

| Mode | Bắt buộc                                                                                         |
| ---- | ------------------------------------------------------------------------------------------------ |
| CBC  | key 16/24/32B, `iv_hex` 16B, `padding` = pkcs7/none, ciphertext bội số 16                        |
| CTR  | key 16/24/32B, `iv_hex` = **toàn bộ counter block 16B**, padding = none                          |
| GCM  | key 16/24/32B, `nonce_hex` (12B khuyến nghị), `auth_tag_hex` 16B, `aad_hex` nếu tài liệu yêu cầu |

## 21. Codec & remux

- Ưu tiên **remux `-c copy`** (không tái mã hóa, không giảm chất lượng).
- Transcoding **chỉ khi bạn đồng ý** (`--transcode` hoặc `allow_transcode = true`),
  mặc định libx264 CRF 18 + AAC 192k. Báo cáo ghi rõ `REMUX` / `TRANSCODE` / `DECRYPTION`.

## 22. Kiểm tra đầu ra

Bắt buộc 2 tầng: **FFprobe** (container/stream/duration/codec) và **FFmpeg decode**
(`-f null -`, toàn bộ hoặc quick 5s). Chỉ `RECOVERY_SUCCESS` khi **cả hai** đạt.
`RECOVERY_PARTIAL` / `OUTPUT_INVALID` / `RECOVERY_FAILED` → **không** đưa vào `output/recovered`.

## 23. Bảo toàn dữ liệu gốc

Nguồn mở `rb`; hash SHA-256 trước và sau; nếu hash đổi → **CRITICAL, dừng, không công bố**.
Tệp trung gian nằm trong `output/temporary/run_*`; chỉ `os.replace` sang output **sau khi đạt**,
với tên mới đặt trước bằng chế độ `"x"` (không đè). Thất bại → xóa hoặc giữ ở `quarantine`
theo `preserve_failed_output`. **Không bao giờ xóa tệp gốc.**

## 24. Không thể phục hồi khi

Tệp 0 byte; payload là HTML/JSON; không còn stream nào đọc được; `moov` mất và không còn
dữ liệu mẫu; nội dung DRM/CENC; thiếu thông số giải mã; thiếu FFmpeg để kiểm chứng.
**Dữ liệu đã mất không thể tái tạo** — remux chỉ giữ lại phần còn nguyên vẹn.

## 25. Giới hạn Phase 2

- Không triển khai giải mã CENC theo sample (`senc/saiz/saio`); nội dung DRM cần trình phát được cấp phép.
- Không khôi phục `moov` bị mất, không carving `mdat` (để dành giai đoạn sau).
- Không sửa trực tiếp box header của tệp gốc.
- Xóa khóa khỏi RAM chỉ ở mức best-effort (Python không đảm bảo xóa string).

## 26. Lệnh Phase 2

```powershell
python main.py                                     # menu 8 mục
python main.py --gui                               # cửa sổ kéo-thả video
python main.py --recover "D:\Videos\sample.mp4"
python main.py --recover "D:\Videos\sample.mp4" --method remux --yes
python main.py --recover "D:\Videos\sample.mp4" --transcode --yes
python main.py --recover "samples\custom_encrypted_sample.mp4" --method decrypt --yes
```

## 27. Thử nghiệm giải mã end-to-end với dữ liệu của chính bạn

```powershell
python tools\make_encrypted_sample.py --out samples
# script in ra key/iv/layout của mẫu -> đặt biến môi trường và điền config.local.toml
python main.py --recover "samples\custom_encrypted_sample.mp4" --method decrypt --yes
```
