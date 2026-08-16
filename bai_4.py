"""
1. Mật khẩu được so sánh trực tiếp
Có thể đang lưu mật khẩu dạng plaintext trong database. Nếu database bị lộ, toàn bộ mật khẩu người dùng có thể bị đọc trực tiếp.
=> Sử dụng Bcrypt để băm mật khẩu khi đăng ký và dùng bcrypt.checkpw() để kiểm tra khi đăng nhập.

2. Đưa mật khẩu vào JWT
Token chứa password, làm lộ thông tin nhạy cảm. JWT thường có thể được giải mã phần payload, dù không thể sửa nội dung nếu không có secret key.
=> Tuyệt đối không đưa password vào JWT. Chỉ nên chứa các thông tin cần thiết như user_id, email, role.

3. Trả về lỗi khác nhau khi email/password sai
"Email không tồn tại" và "Mật khẩu không chính xác" giúp kẻ tấn công biết email nào đã đăng ký. Đây là user enumeration.
=> Dùng một thông báo chung, ví dụ: "Email hoặc mật khẩu không chính xác".

4. JWT không có thời gian hết hạn
Token có thể tồn tại rất lâu. Nếu token bị lộ, người khác có thể sử dụng nó trong thời gian dài.
=> Thêm claim exp để JWT tự hết hạn, ví dụ sau 30 phút hoặc 1 giờ.

5. Không có cơ chế bảo vệ chống brute-force
Kẻ tấn công có thể thử rất nhiều mật khẩu liên tiếp để tìm ra mật khẩu đúng.
=> Giới hạn số lần đăng nhập, rate limiting, khóa/tạm khóa tài khoản khi có quá nhiều lần đăng nhập thất bại.
"""

"""
CODE VIET LAI AN TOAN


SECRET_KEY = "my-secret-key-for-jwt-2026-very-safe"
ALGORITHM = "HS256"


@router.post("/login")
def login(data: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == data.email).first()

    if user is None:
        raise HTTPException(
            status_code=401, detail="Email hoặc mật khẩu không chính xác"
        )

    password_correct = bcrypt.checkpw(
        data.password.encode("utf-8"), user.password.encode("utf-8")
    )

    if not password_correct:
        raise HTTPException(
            status_code=401, detail="Email hoặc mật khẩu không chính xác"
        )

    expire = datetime.now(timezone.utc) + timedelta(minutes=30)

    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "exp": expire,
    }

    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

    return {"success": True, "access_token": token, "token_type": "bearer"}

    """
