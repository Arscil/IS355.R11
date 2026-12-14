# Hướng dẫn cài đặt, cấu hình và chạy demo

**Đề tài:** Xây dựng hệ thống tài trợ thương mại phi tập trung (Blockchain Trade Finance)
**Lớp:** IS355.R11 – GVHD: ThS. Hà Lê Hoài Trung
**Mã nguồn:** https://github.com/Arscil/IS355.R11

Hệ thống gồm ba hợp đồng thông minh (Solidity, chạy trên mạng thử nghiệm Ethereum Sepolia) và một DApp viết bằng Python/Streamlit. Chứng từ được mã hóa rồi lưu trên IPFS qua dịch vụ Pinata.

---

## 1. Công cụ cần cài

| Công cụ | Phiên bản | Dùng để | Tải ở |
|---|---|---|---|
| Node.js | 20 trở lên (nhóm dùng 24.11) | Hardhat: biên dịch, kiểm thử, triển khai hợp đồng | https://nodejs.org |
| Python | 3.11 trở lên (nhóm dùng 3.12) | DApp Streamlit, mã hóa, kiểm thử pytest | https://www.python.org |
| Git | bất kỳ | Tải mã nguồn | https://git-scm.com |
| Trình duyệt | Chrome hoặc Edge | Mở giao diện DApp | |

Kiểm tra sau khi cài:

```
node -v
python --version
git --version
```

## 2. Tài khoản dịch vụ cần có (đều miễn phí)

| Dịch vụ | Cần lấy gì | Ghi vào biến trong `.env` |
|---|---|---|
| Alchemy (https://www.alchemy.com) hoặc Infura | RPC URL của mạng Sepolia | `SEPOLIA_RPC_URL` |
| Etherscan (https://etherscan.io/apis) | API key | `ETHERSCAN_API_KEY` |
| Pinata (https://app.pinata.cloud) | JWT của một API key có quyền pin file | `PINATA_JWT` |
| MetaMask (hoặc ví bất kỳ) | 5 ví thử nghiệm và private key của từng ví | `PRIVATE_KEY_ADMIN`, `PRIVATE_KEY_IMPORTER`, `PRIVATE_KEY_ISSUING_BANK`, `PRIVATE_KEY_EXPORTER`, `PRIVATE_KEY_ADVISING_BANK` |

Mỗi ví cần một ít ETH của Sepolia để trả phí gas, xin ở faucet (ví dụ https://sepoliafaucet.com hoặc https://cloud.google.com/application/web3/faucet/ethereum/sepolia). Mức tối thiểu: ví Admin, Importer, Exporter mỗi ví 0,001 ETH; hai ví ngân hàng mỗi ví 0,0005 ETH.

> Chỉ dùng ví thử nghiệm. Không dùng ví có tài sản thật. Không đưa file `.env` lên mạng.

## 3. Tải mã nguồn và cài thư viện

```
git clone https://github.com/Arscil/IS355.R11.git
cd IS355.R11
npm install
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Trên macOS hoặc Linux, lệnh kích hoạt môi trường ảo là `source .venv/bin/activate`.

Nếu dùng file nén mã nguồn trong bộ nộp bài thì giải nén rồi chạy từ lệnh `npm install`.

## 4. Cấu hình

### 4.1. File `.env`

Sao chép `.env.example` thành `.env` rồi điền các giá trị ở mục 2:

```
copy .env.example .env
```

Các biến còn lại có thể giữ mặc định: `INITIAL_IMPORTER_FUNDS` (số TFUSD cấp cho Importer khi triển khai), `PINATA_GATEWAY`, `KEY_PASSPHRASE` (mật khẩu bảo vệ file khóa RSA, để trống là không mã hóa), `SEPOLIA_GAS_PRICE_GWEI`.

### 4.2. Khóa RSA của bốn bên

```
python -m dapp.keygen
```

Lệnh tạo bốn cặp khóa RSA-2048 trong thư mục `keys/`, dùng để bọc khóa AES của từng chứng từ.

### 4.3. Tài khoản đăng nhập

```
copy users.seed.example.json users.seed.json
```

Mở `users.seed.json`, đổi mật khẩu của năm tài khoản (ít nhất 8 ký tự), rồi chạy:

```
python -m dapp.auth init
```

Lệnh tạo file `users.json`, trong đó mật khẩu chỉ được lưu dưới dạng băm PBKDF2. Năm tài khoản mặc định:

| Tên đăng nhập | Vai trò | Ví gắn với tài khoản |
|---|---|---|
| `importer` | Người mua | Importer |
| `issuingbank` | Ngân hàng phát hành | Issuing Bank |
| `exporter` | Người bán | Exporter |
| `advisingbank` | Ngân hàng thông báo | Advising Bank |
| `khach` | Tài khoản ngoài cuộc, không có role | Admin |

Quyền của tài khoản không khai trong file này: sau khi đăng nhập, DApp đọc role của ví từ hợp đồng thông minh.

## 5. Triển khai hợp đồng lên Sepolia

Thư mục `deployments/` có sẵn địa chỉ ba hợp đồng nhóm đã triển khai, nhưng các hợp đồng đó chỉ cấp role cho ví của nhóm. Để tự chạy demo bằng ví của mình, triển khai một bộ hợp đồng mới:

```
npm run deploy:sepolia
npm run verify:sepolia
```

Lệnh thứ nhất triển khai ba hợp đồng, cấp role cho bốn ví, cấp TFUSD cho Importer, cho hợp đồng quyền trích TFUSD của Importer, rồi ghi địa chỉ mới vào `deployments/sepolia.json`. Lệnh thứ hai xác minh mã nguồn trên Etherscan (không bắt buộc để chạy demo).

Ba hợp đồng của nhóm trên Sepolia, có thể xem trực tiếp mà không cần cài đặt:

| Hợp đồng | Địa chỉ |
|---|---|
| TradeFinanceLC | https://sepolia.etherscan.io/address/0xf7B1a5713a0Fe932EA76E34fd1A621257C798467 |
| StableToken (TFUSD) | https://sepolia.etherscan.io/address/0xc4C45A56574E7F79Ac23D9f228ABd44f8a2157d6 |
| BillOfLadingNFT (eBL) | https://sepolia.etherscan.io/address/0x5CB2D706D1B9CDA825fe946b381523b624D470af |

## 6. Kiểm thử (không cần mạng, không cần `.env`)

```
npx hardhat test
python -m pytest
```

Kết quả mong đợi: 35 test hợp đồng đạt và 59 test Python đạt. Xem độ phủ mã của hợp đồng bằng `npx hardhat coverage`.

## 7. Chạy demo

### 7.1. Kiểm tra trước khi chạy

```
python -m dapp.preflight
```

Lệnh kiểm tra kết nối RPC, hợp đồng, số dư ETH và role của từng ví, số dư TFUSD, khóa RSA, Pinata và Etherscan. Khi mọi mục đều ổn, lệnh in "Sẵn sàng demo".

### 7.2. Chạy DApp

```
streamlit run app.py
```

Mở http://localhost:8501 và đăng nhập. Mỗi tab trình duyệt là một phiên đăng nhập riêng, nên có thể mở năm tab cho năm tài khoản. Phiên tự hết hạn sau 30 phút không thao tác; tải lại trang thì phải đăng nhập lại.

### 7.3. Luồng demo chính

| Bước | Tài khoản | Thao tác | Kết quả |
|---|---|---|---|
| 1 | `importer` | Mở khung "Mở L/C mới", bấm "Mã hóa điều khoản, đưa lên IPFS và mở L/C" | L/C ở trạng thái Chờ duyệt |
| 2 | `issuingbank` | Chọn L/C, bấm "Duyệt và ký quỹ" | 50.000 TFUSD bị khóa trong hợp đồng; trạng thái Đã phát hành |
| 3 | `exporter` | Chọn L/C, bấm "Mã hóa, đưa lên IPFS và nộp chứng từ" | Ba chứng từ lên IPFS, NFT vận đơn được tạo; trạng thái Đã nộp chứng từ |
| 4 | `advisingbank` | Bấm "Tải từ IPFS, giải mã và đối chiếu", rồi "Thanh toán" | TFUSD chuyển cho Exporter, NFT chuyển cho Importer; trạng thái Đã thanh toán |
| 5 | `importer` | Chọn L/C, bấm "Đóng L/C" | Trạng thái Đã đóng |
| 6 | `khach` | Tab "Phân quyền IPFS", yêu cầu đọc chứng từ của L/C | Bị từ chối, có ghi trong nhật ký truy cập |

Các nhánh khác (chứng từ sai lệch rồi nộp lại, từ chối L/C, hủy L/C quá hạn) có trong video demo của nhóm.

Sau mỗi lần bấm nút gửi giao dịch, chờ thông báo màu xanh kèm link Etherscan rồi mới làm bước kế tiếp; mỗi giao dịch mất khoảng 15 đến 30 giây.

### 7.4. Chạy kịch bản tự động (không cần giao diện)

```
npm run demo:sepolia
python -m dapp.demo_ipfs
```

Lệnh thứ nhất chạy bốn nhánh nghiệp vụ trên Sepolia và in link từng giao dịch. Lệnh thứ hai chạy một L/C có dữ liệu thật trên IPFS và nhật ký truy cập.

Muốn thử hợp đồng trên máy, không tốn ETH: mở một cửa sổ chạy `npm run node`, cửa sổ khác chạy `npm run deploy:local` rồi `npm run demo:local`.

## 8. Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| `Chưa có deployments/sepolia.json` | Chưa triển khai hợp đồng: chạy `npm run deploy:sepolia`. |
| `Thiếu PRIVATE_KEY_… trong .env` | Chưa điền đủ 5 private key trong `.env`. |
| `Không thấy users.seed.json` | Chưa sao chép `users.seed.example.json` (mục 4.3). |
| App báo đỏ "Contract từ chối …" | Giao dịch chưa được gửi nên không mất phí. Đọc lý do, chọn đúng L/C và đúng tài khoản rồi làm lại. |
| Danh sách L/C chưa cập nhật | Bấm "Làm mới dữ liệu" ở thanh bên. |
| Tải chứng từ từ IPFS chậm | Gateway công cộng đang chậm; chờ thêm hoặc đặt `PINATA_GATEWAY` riêng trong `.env`. |
| Giao dịch báo thiếu phí | Ví hết ETH Sepolia: xin thêm ở faucet. |
| Đăng nhập báo tạm khóa | Nhập sai 5 lần liên tiếp thì tài khoản bị khóa 60 giây; chờ rồi thử lại. |

## 9. Cấu trúc thư mục mã nguồn

| Đường dẫn | Nội dung |
|---|---|
| `contracts/` | `TradeFinanceLC.sol`, `StableToken.sol`, `BillOfLadingNFT.sol` |
| `scripts/` | Triển khai, xác minh, kịch bản demo on-chain |
| `test/` | 35 unit test hợp đồng (Hardhat) |
| `dapp/` | Đăng nhập, kết nối blockchain, mã hóa, IPFS, RBAC, chứng từ, kiểm tra trước demo |
| `tests_py/` | 59 test Python |
| `app.py` | Giao diện Streamlit |
| `deployments/` | Địa chỉ và ABI của các hợp đồng đã triển khai |
