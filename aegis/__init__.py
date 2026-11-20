from . import workdir as _workdir

_workdir.apply()  # nếu đặt AEGIS_WORK thì file tạm (Semgrep, CodeQL, tempfile) cũng đi theo sang ổ đó
