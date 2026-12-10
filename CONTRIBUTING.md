# Đóng góp cho nilgate

Cảm ơn bạn quan tâm tới nilgate! Mọi đóng góp đều được hoan nghênh.

## Bắt đầu từ đâu

- **Đề xuất rule:** mở issue theo mẫu [Đề xuất rule mới](https://github.com/nilgate/nilgate/issues/new?template=propose-rule.yml).
- **Báo nhầm:** dùng mẫu [False positive](https://github.com/nilgate/nilgate/issues/new?template=false-positive.yml).
- **Báo lỗi:** dùng mẫu [Bug report](https://github.com/nilgate/nilgate/issues/new?template=bug-report.yml).
- **Ý tưởng lớn:** thảo luận ở [Discussions › Ideas](https://github.com/nilgate/nilgate/discussions/categories/ideas) trước khi code.
- **Lỗ hổng bảo mật:** xem [SECURITY.md](SECURITY.md), không mở issue công khai.

## Quy trình pull request

1. Fork repo và tạo nhánh từ `main`.
2. Giữ thay đổi nhỏ, tập trung một mục đích.
3. Thêm test cho rule mới: ít nhất một ca bắt đúng và một ca không được bắt.
4. Đảm bảo CI xanh.
5. Ký DCO cho từng commit (xem bên dưới).

## Developer Certificate of Origin (DCO)

nilgate dùng [DCO](https://developercertificate.org/) thay cho CLA. Mỗi commit cần dòng:

```
Signed-off-by: Tên Của Bạn <email@example.com>
```

Thêm tự động bằng `git commit -s`.

## Giấy phép

Khi đóng góp, bạn đồng ý rằng đóng góp được phát hành theo giấy phép [Apache-2.0](LICENSE).

## Quy tắc ứng xử

Tham gia dự án đồng nghĩa với việc tuân thủ [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
