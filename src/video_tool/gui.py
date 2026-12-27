"""Optional drag-and-drop GUI for selecting a local video file."""
from __future__ import annotations

import re
import threading
from queue import Queue
from pathlib import Path
from tkinter import Button, Entry, Frame, Label, StringVar, filedialog, messagebox

from .utils.config_loader import AppConfig


def parse_drop_paths(data: str) -> list[Path]:
    """Parse Tk DND_FILES data, including paths wrapped in braces."""
    paths: list[Path] = []
    position = 0
    for match in re.finditer(r"\{([^}]*)\}|([^{}\s]+)", data):
        raw = match.group(1) if match.group(1) is not None else match.group(2)
        if raw:
            paths.append(Path(raw))
        position = match.end()
    if position == 0 and data.strip():
        paths.append(Path(data.strip()))
    return paths


def run_gui(config: AppConfig) -> int:
    """Open a local-file drag-and-drop window."""
    try:
        from tkinterdnd2 import DND_FILES, TkinterDnD
    except ImportError:
        raise RuntimeError(
            "Drag-and-drop GUI dependency is missing. "
            "Install requirements.txt with python -m pip install -r requirements.txt."
        ) from None

    from .cli import _run_analysis, _run_recovery

    root = TkinterDnD.Tk()
    root.title("MP4 Analyzer & Recovery Tool")
    root.geometry("620x330")
    root.resizable(False, False)

    selected_path: Path | None = None
    busy = False
    root.configure(padx=24, pady=20)

    Label(root, text="Kéo video vào vùng bên dưới", font=("Segoe UI", 15, "bold")).pack(pady=(0, 12))
    path_var = StringVar()
    path_entry = Entry(root, textvariable=path_var, state="readonly", width=72)
    path_entry.pack(pady=(0, 10))

    drop_label = Label(
        root, text="Thả tệp video MP4/MOV/MKV tại đây",
        relief="groove", bd=2, width=58, height=5,
        font=("Segoe UI", 11),
    )
    drop_label.pack(pady=(0, 14))
    drop_label.drop_target_register(DND_FILES)

    status_var = StringVar(value="Chưa có video nào được chọn.")
    Label(root, textvariable=status_var, wraplength=560, justify="left").pack(pady=(0, 12))

    status_queue: Queue[str] = Queue()

    def set_status(message: str) -> None:
        status_queue.put(message)

    def poll_status() -> None:
        while not status_queue.empty():
            status_var.set(status_queue.get_nowait())
        root.after(100, poll_status)

    root.after(100, poll_status)

    def select_path(path: Path) -> None:
        nonlocal selected_path
        if not path.is_file():
            set_status(f"[LỖI] Không phải tệp hợp lệ: {path}")
            return
        selected_path = path.expanduser()
        path_var.set(str(selected_path))
        set_status(f"Đã chọn: {selected_path.name}")

    def on_drop(event) -> None:
        paths = parse_drop_paths(event.data)
        if not paths:
            set_status("[LỖI] Không đọc được đường dẫn tệp.")
            return
        select_path(paths[0])
        if len(paths) > 1:
            set_status(f"Đã chọn tệp đầu tiên trong {len(paths)} tệp được thả.")

    def browse() -> None:
        path = filedialog.askopenfilename(
            title="Chọn video",
            filetypes=[
                ("Video", "*.mp4 *.mov *.mkv *.avi *.ts *.m4v"),
                ("Tất cả tệp", "*.*"),
            ],
        )
        if path:
            select_path(Path(path))

    def run_action(action: str) -> None:
        nonlocal busy
        if busy:
            return
        if selected_path is None:
            set_status("[LỖI] Hãy kéo video vào hoặc bấm Chọn video.")
            return
        if action == "recover" and not messagebox.askyesno(
                "Xác nhận khôi phục", "Bắt đầu khôi phục video đã chọn?"):
            return

        busy = True
        set_status("Đang xử lý... vui lòng không đóng cửa sổ.")

        def worker() -> None:
            nonlocal busy
            try:
                if action == "analyze":
                    code = _run_analysis(config, str(selected_path))
                    message = "Phân tích hoàn tất." if code == 0 else "Phân tích thất bại."
                else:
                    code = _run_recovery(config, selected_path, assume_yes=True)
                    message = "Khôi phục hoàn tất." if code == 0 else "Khôi phục thất bại."
                set_status(message)
            except Exception as exc:
                set_status(f"[LỖI] {exc}")
            finally:
                busy = False

        threading.Thread(target=worker, daemon=True).start()

    drop_label.dnd_bind("<<Drop>>", on_drop)
    button_frame = Frame(root)
    button_frame.pack()
    Button(button_frame, text="Chọn video", command=browse).pack(side="left", padx=6)
    Button(button_frame, text="Phân tích", command=lambda: run_action("analyze")).pack(side="left", padx=6)
    Button(button_frame, text="Khôi phục", command=lambda: run_action("recover")).pack(side="left", padx=6)

    root.mainloop()
    return 0
