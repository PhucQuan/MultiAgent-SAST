"""Request handlers."""
import ast
import os
import subprocess

from . import security as sec



def view_01(value):
    name = sec.strip_traversal(value)
    return open(os.path.join(sec.BASE, name)).read()


def view_02(value):
    name = sec.reject_dotdot_prefix(value)
    return open(os.path.join(sec.BASE, name)).read()


def view_03(value):
    name = sec.sanitize_path(value)
    return open(os.path.join(sec.BASE, name)).read()


def view_04(value):
    name = sec.safe_basename(value)
    return open(os.path.join(sec.BASE, name)).read()


def view_05(value):
    full = sec.confine_to_base(value)
    return open(full).read()


def view_06(value):
    name = sec.allow_listed_name(value)
    return open(os.path.join(sec.BASE, name)).read()



def view_07(db, value):
    v = sec.escape_quotes(value)
    return db.execute(f"SELECT * FROM orders WHERE id = {v}")


def view_08(db, value):
    v = sec.drop_single_quotes(value)
    return db.execute(f'SELECT * FROM users WHERE name = "{v}"')


def view_09(db, value):
    v = sec.escape_sql(value)
    return db.execute(f"SELECT * FROM users WHERE name = '{v}'")


def view_10(db, value):
    return db.execute("SELECT * FROM users WHERE name = ?", (value,))


def view_11(db, value):
    v = sec.escape_quotes(value)
    return db.execute(f"SELECT * FROM users WHERE name = '{v}'")


def view_12(db, value):
    v = sec.to_int(value)
    return db.execute(f"SELECT * FROM orders WHERE id = {v}")



def view_13(value):
    host = sec.remove_semicolons(value)
    return os.system("ping -c 1 " + host)


def view_14(value):
    host = sec.remove_shell_separators(value)
    return os.system("ping -c 1 " + host)


def view_15(value):
    host = sec.sanitize_cmd(value)
    return os.system("ping -c 1 " + host)


def view_16(value):
    host = sec.shell_quote(value)
    return os.system("ping -c 1 " + host)


def view_17(value):
    return subprocess.run(["ping", "-c", "1", value], check=False)


def view_18(value):
    host = sec.valid_hostname(value)
    return os.system("ping -c 1 " + host)



def view_19(http, value):
    url = sec.block_metadata_ip(value)
    return http.get(url)


def view_20(http, value):
    url = sec.block_loopback(value)
    return http.get(url)


def view_21(http, value):
    url = sec.validate_url(value)
    return http.get(url)


def view_22(http, value):
    url = sec.allow_listed_url(value)
    return http.get(url)


def view_23(http, value):
    url = sec.api_url(value)
    return http.get(url)



def view_24(value):
    v = sec.strip_script_tags(value)
    return f"<p>Hello {v}</p>"


def view_25(value):
    v = sec.escape_if_script(value)
    return f"<p>Hello {v}</p>"


def view_26(value):
    v = sec.clean_html(value)
    return f"<p>Hello {v}</p>"


def view_27(value):
    v = sec.html_escape(value)
    return f"<p>Hello {v}</p>"


def view_28(value):
    v = sec.alnum_only(value)
    return f"<p>Hello {v}</p>"



def view_29(value):
    expr = sec.forbid_import(value)
    return eval(expr)


def view_30(value):
    expr = sec.safe_expr(value)
    return eval(expr)


def view_31(value):
    return ast.literal_eval(value)


def view_32(value):
    expr = sec.arithmetic_only(value)
    return eval(expr)


def view_33(value):
    host = sec.hostname_prefix_ok(value)
    return os.system("ping -c 1 " + host)



def view_34(value):
    name = sec.no_parent_then_decode(value)
    return open(os.path.join(sec.BASE, name)).read()


def view_35(value):
    name = sec.no_parent_then_normalise(value)
    return open(os.path.join(sec.BASE, name)).read()


def view_36(value):
    full = sec.decode_then_confine(value)
    return open(full).read()


def view_37(http, value):
    url = sec.not_loopback(value)
    return http.get(url)


def view_38(http, value):
    url = sec.public_address_only(value)
    return http.get(url)


def view_39(value):
    v = sec.text_escape(value)
    return f'<a href="/u" title="{v}">profile</a>'


def view_40(value):
    v = sec.html_escape(value)
    return f'<a href="/u" title="{v}">profile</a>'


def view_41(value):
    v = sec.first_tag_escaped(value)
    return f"<p>Hello {v}</p>"


def view_42(db, value):
    col = sec.escape_quotes_for_column(value)
    return db.execute(f"SELECT * FROM items ORDER BY {col}")


def view_43(db, value):
    col = sec.column_from_allow_list(value)
    return db.execute(f"SELECT * FROM items ORDER BY {col}")


def view_44(value):
    expr = sec.forbid_dunder(value)
    return eval(expr)


def view_45(value):
    v = sec.text_escape(value)
    return f"<p>Hello {v}</p>"

# ruff: noqa: I001  (line numbers in manifest.json must stay stable: do not reformat this file)
