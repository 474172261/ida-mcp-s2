"""
IDA MCP Server 实现
使用 FastMCP 和 HTTP transport
"""

import idapro
import ida_auto
import ida_loader
import json
import socket
import struct
import threading
import uuid
from typing import Dict, List, Optional, Any, Optional, Union, Annotated
from pathlib import Path
import subprocess
import sys
import os
import logging

from fastmcp import FastMCP
from ida_mcp_s2.logger import get_logger, set_debug
from ida_mcp_s2.utils import format_struct

# Initialize FastMCP server
mcp = FastMCP("ida-mcp-s2")

# Global session management
sessions: Dict[str, "IDASession"] = {}
session_lock = threading.Lock()
db_dir: Path = Path(".")
g_persist_changes = False
g_id_nums = 0

def get_session_id():
    global g_id_nums
    g_id_nums += 1
    return 'sid_{:04x}'.format(g_id_nums)

g_parent_name = 'parent'

def _get_rpc_timeout() -> float:
    try:
        return max(float(os.environ.get("IDA_MCP_RPC_TIMEOUT", "300")), 1.0)
    except ValueError:
        return 300.0


def _terminate_worker(process: subprocess.Popen):
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _send_message(sock: socket.socket, data: dict):
    encoded = json.dumps(data).encode("utf-8")
    sock.sendall(struct.pack("!I", len(encoded)))
    sock.sendall(encoded)


def _recv_all(sock: socket.socket, size: int, allow_eof: bool = False):
    data = bytearray()
    while len(data) < size:
        packet = sock.recv(size - len(data))
        if not packet:
            if allow_eof and not data:
                return None
            raise ConnectionError("Socket closed before the RPC message was complete")
        data.extend(packet)
    return data


def _recv_message(sock: socket.socket, allow_eof: bool = False):
    header = _recv_all(sock, 4, allow_eof)
    if header is None:
        return None
    size = struct.unpack("!I", header)[0]
    return json.loads(_recv_all(sock, size).decode("utf-8"))


def _save_worker_database(logger):
    path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    if not path:
        raise RuntimeError("No open database to save")
    if not ida_loader.save_database(path, 0):
        raise RuntimeError(f"IDA failed to save database: {path}")
    logger.info("Database saved: %s", path)


class IDASession:
    """
    IDA会话
    管理一个IDALib工作进程
    """

    def __init__(self, session_id: str, db_path: str):
        global g_persist_changes
        self.session_id = session_id
        self.db_path = db_path
        self.logger = get_logger(g_parent_name)
        self.persist_changes = g_persist_changes
        self.rpc_lock = threading.RLock()
        self.parent_sock = None
        self.process = None
        self._start_worker()

    def _start_worker(self):
        """Start the worker process"""
        entry_script = Path(__file__).resolve().parent.parent / "main.py"
        command = [
            sys.executable,
            str(entry_script),
            "--worker",
            os.path.abspath(self.db_path),
            self.session_id,
            "1" if self.persist_changes else "0",
            "1" if self.logger.isEnabledFor(logging.DEBUG) else "0",
        ]
        parent_sock, child_sock = socket.socketpair()
        process = None
        try:
            parent_sock.settimeout(_get_rpc_timeout())
            if os.name == "nt":
                # Windows shares sockets with a specific PID after process creation.
                process = subprocess.Popen(command, stdin=subprocess.PIPE)
                with process.stdin as startup_pipe:
                    startup_pipe.write(child_sock.share(process.pid))
            else:
                fd = child_sock.fileno()
                command.append(str(fd))
                process = subprocess.Popen(command, pass_fds=(fd,))
        except BaseException:
            parent_sock.close()
            if process is not None:
                _terminate_worker(process)
            raise
        finally:
            child_sock.close()

        self.parent_sock = parent_sock
        self.process = process

        self.logger.info(f"Started IDA worker process for session {self.session_id}")

    def call(self, method: str, params: Dict) -> Dict:
        """调用IDA工作进程"""
        with self.rpc_lock:
            exit_code = self.process.poll()
            if exit_code is not None:
                raise ConnectionError(f"IDA worker exited with code {exit_code}")

            try:
                _send_message(self.parent_sock, {"method": method, "params": params})
                return _recv_message(self.parent_sock)
            except socket.timeout as e:
                try:
                    _terminate_worker(self.process)
                finally:
                    self.parent_sock.close()
                raise TimeoutError(f"IDA worker RPC timed out during {method}") from e

    def close(self, save: Optional[bool] = None) -> bool:
        """关闭会话

        Args:
            save: 可选参数，指定是否保存变更。如果提供，会覆盖 worker 启动时的默认设置
        """
        self.logger.info(f"Try to close session {self.session_id}")
        with self.rpc_lock:
            try:
                response = self.call("shutdown", {"save": save})
            except (OSError, ValueError):
                self._finish_close()
                raise

            if not response.get("success"):
                # The worker can still serve requests after a failed save.
                raise RuntimeError(response.get("error", "IDA worker could not close the database"))

            if self._finish_close() != 0:
                raise RuntimeError(f"IDA worker {self.session_id} did not exit cleanly")
            self.logger.info(f"Closed session {self.session_id}")
            return response["data"]["saved"]

    def _finish_close(self):
        self.parent_sock.close()
        try:
            return self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.logger.warning(f"IDA worker {self.session_id} did not exit, terminating")
            _terminate_worker(self.process)
            return None

    def reload(self, save_changes: Optional[bool] = None) -> bool:
        """重新载入 IDA worker 进程，保持 session_id 不变

        Args:
            save_changes: 重载前是否保存当前的数据库修改
        """
        with self.rpc_lock:
            saved = self.close(save=save_changes)
            self._start_worker()
            return saved


def _ida_worker(
    rpc_sock: socket.socket,
    db_path: str,
    persist_changes: bool,
    session_id: str,
    debug_enabled: bool,
):
    """
    IDA工作进程
    在每个进程中只能打开一个IDA数据库
    """
    import signal
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    set_debug(debug_enabled)
    logger = get_logger("child")
    logger.info(f"IDA worker started for database: {db_path}")
    logger.info(f"Worker PID: {os.getpid()}, Session: {session_id[:8]}")

    database_open = False
    try:
        logger.info(f"Opening database: {db_path}")
        status = idapro.open_database(db_path, True)
        if status != 0:
            raise RuntimeError(f"IDA failed to open database (code {status}): {db_path}")
        database_open = True

        ida_auto.auto_wait()
        logger.info("Database loaded and auto-analysis complete")

        from ida_mcp_s2.ida_functions import IDAFunctions

        ida_funcs = IDAFunctions(db_path)
        shutdown_requested = False
        saved = False

        while True:
            try:
                request = _recv_message(rpc_sock, allow_eof=True)
                if request is None:
                    break

                method = request.get("method")
                params = request.get("params", {})

                if method == "shutdown":
                    save = params.get("save")
                    if save is None:
                        save = persist_changes
                    logger.info(f"Received shutdown command (save={save})")
                    if save:
                        try:
                            _save_worker_database(logger)
                        except Exception as error:
                            logger.error("Database save failed: %s", error)
                            _send_message(rpc_sock, {"success": False, "error": str(error)})
                            continue
                        saved = True
                    shutdown_requested = True
                    break

                handler = getattr(ida_funcs, method, None)
                if handler:
                    try:
                        result = handler(params)
                        response = {"success": True, "data": result}
                    except Exception as e:
                        import traceback
                        error_info = traceback.format_exc()
                        logger.error(f"Error in {method}: {error_info}")
                        response = {"success": False, "error": str(e)}
                else:
                    response = {"success": False, "error": f"Unknown method: {method}"}

                _send_message(rpc_sock, response)

            except Exception as e:
                logger.error(f"Error in worker loop: {e}")
                break

        if not shutdown_requested and persist_changes:
            _save_worker_database(logger)
            saved = True

        logger.info("Closing database")
        database_open = False
        idapro.close_database(False)
        if not saved:
            logger.info("Database closed without saving changes")
        if shutdown_requested:
            _send_message(rpc_sock, {"success": True, "data": {"saved": saved}})

    except ImportError as e:
        logger.error(f"Failed to import IDA modules: {e}")
        logger.error("Make sure this script is run from within IDA environment")
    except Exception as e:
        import traceback
        error_info = traceback.format_exc()
        logger.error(error_info)
    finally:
        try:
            if database_open:
                idapro.close_database(False)
        finally:
            rpc_sock.close()
            logger.info("IDA worker terminated")


# Helper functions for session management
def _get_session(session_id: str) -> Optional[IDASession]:
    """获取会话"""
    with session_lock:
        return sessions.get(session_id)


def _remove_exited_session(session: IDASession) -> bool:
    if session.process.poll() is None:
        return False

    session.parent_sock.close()
    with session_lock:
        if sessions.get(session.session_id) is session:
            del sessions[session.session_id]
            return True
    return False


def _monitor_worker_exits(stop_event: threading.Event):
    while not stop_event.wait(1):
        with session_lock:
            active_sessions = list(sessions.values())
        for session in active_sessions:
            # Reload may temporarily leave the session between two workers.
            if not session.rpc_lock.acquire(blocking=False):
                continue
            try:
                if _remove_exited_session(session):
                    session.logger.info(
                        "Removed session %s after worker exited (code %s)",
                        session.session_id, session.process.returncode,
                    )
            finally:
                session.rpc_lock.release()


def _call_ida_method(session_id: str, method: str, params: List) -> Any:
    """调用IDA方法"""
    if not session_id:
        return {"error": "Session ID is required"}

    session = _get_session(session_id)
    if not session:
        return {"error": "Session not found"}

    logger = get_logger(g_parent_name)
    logger.debug("call ida function: " + method + " " + str(params))
    result = session.call(method, params)
    if result.get("success"):
        logger.debug("call ida function result: ")
        logger.debug(format_struct(result.get("data")))
        return result.get("data")
    else:
        raise ValueError(result.get("error", "Unknown error"))


# MCP Tools - Database Management
@mcp.tool()
def list_sessions() -> Dict[str, Any]:
    """List all active IDA database sessions"""
    with session_lock:
        session_list = {}
        for session_id, session in sessions.items():
            session_list[session_id] = {
                "database": Path(session.db_path).name,
            }
        return {"sessions": session_list}


@mcp.tool()
def list_databases() -> Dict[str, Any]:
    """List available IDA database files and other files"""
    databases = {}
    other_files = {}
    
    # 遍历目录中的所有文件
    for file_path in db_dir.iterdir():
        if not file_path.is_file():
            continue
            
        file_info = {
            "size": file_path.stat().st_size,
            "modified": file_path.stat().st_mtime,
        }
        
        # 判断是否为 IDA 数据库文件
        if file_path.suffix.lower() in [".idb", ".i64"]:
            databases[file_path.name] = file_info
        else:
            other_files[file_path.name] = file_info
    
    return {
        "databases": databases,
        "other_files": other_files
    }


@mcp.tool()
def open_database(name: str) -> Dict[str, Any]:
    """Open an IDA database

    Args:
        name: Database file name (with or without extension)
    """
    logger = get_logger(g_parent_name)

    # Security: validate database name (no path traversal)
    if "/" in name or "\\" in name or ".." in name:
        raise ValueError("Invalid database name")

    with session_lock:
        for session_id, session in sessions.items():
            if Path(session.db_path).name == name:
                logger.info(f"already opened {name}")
                return  {
                    "session_id": session_id,
                    "database": Path(session.db_path).name,
                    "path": session.db_path,
                }

    # Check if database exists
    db_path = db_dir / name
    if not db_path.exists():
        # Try with .idb or .i64 extension
        for ext in [".idb", ".i64"]:
            alt_path = db_dir / (name + ext)
            if alt_path.exists():
                db_path = alt_path
                break

    if not db_path.exists():
        raise ValueError(f"Database not found: {name}")

    # Create new session
    session_id = get_session_id()
    try:
        session = IDASession(session_id, str(db_path))
        with session_lock:
            sessions[session_id] = session

        return {
            "session_id": session_id,
            "database": str(db_path.name),
        }
    except Exception as e:
        raise ValueError(f"Failed to open database: {e}")


@mcp.tool()
def close_database(session_id: str, save_changes: Optional[bool] = None) -> Dict[str, Any]:
    """Close an IDA database session

    Args:
        session_id: The session ID returned by open_database
        save_changes: Save before closing. If omitted, use the server's --save_change setting.
    """
    session = _get_session(session_id)
    if not session:
        raise ValueError("Session not found")

    with session.rpc_lock:
        try:
            saved = session.close(save=save_changes)
        finally:
            _remove_exited_session(session)
    return {"closed": True, "saved": saved}


@mcp.tool()
def reload_database(session_id: str, save_changes: Optional[bool] = None) -> Dict[str, Any]:
    """重新载入 IDA worker 进程，保持 session_id 不变

    Args:
        session_id: 会话 ID
        save_changes: Save before reloading. If omitted, use the server's --save_change setting.
    """
    session = _get_session(session_id)
    if not session:
        raise ValueError("未找到会话")

    with session.rpc_lock:
        try:
            saved = session.reload(save_changes)
        finally:
            _remove_exited_session(session)
    return {"reloaded": True, "session_id": session_id, "saved": saved}


@mcp.tool()
def list_funcs(session_id: str, queries: Optional[List[Dict]] = None) -> Dict[str, Any]:
    """List functions in the database

    Args:
        session_id: The session ID
        queries: 可选项, List of {offset: int, limit: int, regex:str} dictionaries
            offset: int, 分页偏移
            limit: int, 返回结果限制. 0表示无限制
            regex: str, 正则表达式筛选函数结果
    """
    if not queries:
        queries = [{'offset':0,'limit':0,'regex':'.*'}]
    return _call_ida_method(session_id, "list_funcs", queries)


@mcp.tool()
def get_func_by_addr(session_id: str, queries: List[str]) -> Dict[str, Any]:
    """Look up functions by name or address

    Args:
        session_id: The session ID
        queries: str, list of addresses
    """
    return _call_ida_method(session_id, "get_func_by_addr", queries)


@mcp.tool()
def decompile(session_id: str, addr: str, offset: int = 0, limit: int = 0) -> Dict:
    """Decompile a function with line numbers and update structure field xrefs.

    Args:
        session_id: The session ID
        addr: str, Function address
        offset: Start character offset in the unnumbered pseudocode
        limit: Maximum number of unnumbered characters, or 0 for all remaining text
    """
    result = _call_ida_method(session_id, "decompile", [addr, offset, limit])
    return result.get("result", "")


@mcp.tool()
def disasm(session_id: str, addr: str, offset: int = 0, limit: int = 0) -> Dict:
    """Disassemble a function

    Args:
        session_id: The session ID
        addr: str, Function address
        offset: int, Start offset for pagination
        limit: int, Maximum number of results
    """
    result = _call_ida_method(session_id, "disasm", [addr, offset, limit])
    return result.get("result", "")


@mcp.tool()
def pseudocode_to_assembly(session_id: str, addr: str, line_number: int) -> Dict:
    """Find the assembly for a numbered pseudocode line and show the surrounding instructions.

    Args:
        session_id: The session ID
        addr: Function address
        line_number: One-based line number from decompile. The search starts
            at the first non-whitespace character on that line.

    Returns the target address and up to five assembly lines. Context stays
    within the target's segment.
    """
    return _call_ida_method(session_id, "pseudocode_to_assembly", [addr, line_number])


@mcp.tool()
def save_viewed_functions(session_id: str, restart_record: bool = False) -> str:
    """Save viewed function names to a file in the current database folder."""
    try:
        result = _call_ida_method(
            session_id,
            "save_viewed_functions",
            [restart_record],
        )
    except Exception:
        return "error"

    if isinstance(result, dict):
        return result.get("result", "error")
    return "error"


# MCP Tools - Cross References and Call Graph


@mcp.tool()
def xrefs_to_addr(session_id: str, addrs: List[str]) -> Dict[str, Any]:
    """Get cross references to addresses

    Args:
        session_id: The session ID
        addrs: List of addresses to find references to. eg: Data address/name, code address, func name/address.
    """
    return _call_ida_method(session_id, "xrefs_to_addr", addrs)


@mcp.tool()
def xrefs_to_field(session_id: str, queries: List[Dict[str, str]]) -> Dict[str, Any]:
    """Get cross references to structure fields

    Args:
        session_id: The session ID
        queries: List of {struct: str, field: str} dictionaries
    """
    return _call_ida_method(session_id, "xrefs_to_field", queries)


@mcp.tool()
def callees(session_id: str, addrs: List[str]) -> Dict[str, Any]:
    """Get functions called by the specified functions

    Args:
        session_id: The session ID
        addrs: List[str], List of function addresses
    """
    return _call_ida_method(session_id, "callees", addrs)


# MCP Tools - Data Reading


@mcp.tool()
def get_bytes(session_id: str, addrs: List[str]) -> Dict[str, Any]:
    """Read bytes at addresses

    Args:
        session_id: The session ID
        addrs: List[str], List of addresses to read from
    """
    return _call_ida_method(session_id, "get_bytes", addrs)


@mcp.tool()
def get_int(session_id: str, queries: List[Dict[str, str]]) -> Dict[str, Any]:
    """Read integers at addresses

    Args:
        session_id: The session ID
        queries: List of {addr: str, type: str} dictionaries
                type can be: i8, u8, i16le, u16le, i16be, u16be, i32le, u32le, i32be, u32be, i64le, u64le, i64be, u64be
    """
    return _call_ida_method(session_id, "get_int", queries)


@mcp.tool()
def read_string(session_id: str, addrs: List[str]) -> Dict[str, Any]:
    """Read strings at addresses

    Args:
        session_id: The session ID
        addrs: List of addresses to read from
    """
    return _call_ida_method(session_id, "read_string", addrs)


# MCP Tools - Globals and Imports

@mcp.tool()
def search_in_strings_window(session_id: str, pattern: str, offset: int = 0, limit: int = 10)-> Dict:
    """ search strings with pattern

    Args:
        pattern: regex
        offset : Start offset for pagination
        limit: Maximum number of results
    """
    return _call_ida_method(session_id, "search_in_strings_window", [pattern, offset, limit])


@mcp.tool()
def list_globals(
    session_id: str, offset: int = 0, limit: int = 10, contain: Optional[str] = "*"
) -> Dict[str, Any]:
    """List global variables

    Args:
        session_id: The session ID
        offset: int, Start offset for pagination
        limit: int, Maximum number of results
        contain: str, contain globals by name substring. Optional
    """
    return _call_ida_method(session_id, "list_globals", [offset, limit, contain])


@mcp.tool()
def get_global_value(session_id: str, queries: List[str]) -> Dict[str, Any]:
    """Get values of global variables

    Args:
        session_id: The session ID
        queries: List of global variable names or addresses
    """
    return _call_ida_method(session_id, "get_global_value", queries)


@mcp.tool()
def list_imports(session_id: str, offset: int = 0, limit: int = 10, contain: Optional[str] = "*") -> Dict[str, Any]:
    """List imported symbols

    Args:
        session_id: The session ID
        offset: Start offset for pagination
        limit: Maximum number of results
        contain: contain globals by name substring. Optional
    """
    return _call_ida_method(session_id, "list_imports", [offset, limit, contain])


# MCP Tools - Stack Frame Operations


@mcp.tool()
def stack_frame(session_id: str, addrs: List[str]) -> Dict[str, Any]:
    """Get stack frame information for functions

    Args:
        session_id: The session ID
        addrs: List of function addresses
    """
    return _call_ida_method(session_id, "stack_frame", addrs)


@mcp.tool()
def declare_stack_variable(
    session_id: str, items: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Declare stack variables

    Args:
        session_id: The session ID
        items: List of {ea: str/int, offset: str/int, name: str, type: str}
    """
    return _call_ida_method(session_id, "declare_stack_variable", items)


@mcp.tool()
def delete_stack_variable(
    session_id: str, items: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Delete stack variables

    Args:
        session_id: The session ID
        items: List of {ea: str/int, name: str}
    """
    return _call_ida_method(session_id, "delete_stack_variable", items)


# MCP Tools - Structure Operations


@mcp.tool()
def read_struct_define(session_id: str, queries: List[str]) -> Dict[str, Any]:
    """Read structure definitions

    Args:
        session_id: The session ID
        queries: List of structure names
    """
    return _call_ida_method(session_id, "read_struct_define", queries)


@mcp.tool()
def search_structs(session_id: str, pattern_str: str, ignore_case: bool = True) -> Dict[str, Any]:
    """Search structures by name pattern

    Args:
        session_id: The session ID
        pattern_str: Regex pattern to match structure names
        ignore_case: true or false
    """
    return _call_ida_method(session_id, "search_structs", [pattern_str, ignore_case])


@mcp.tool()
def create_struct_from_c(session_id: str, declarations: List[str], is_update: bool = False) -> Dict[str, Any]:
    """Create structures from C declarations

    Args:
        session_id: The session ID
        declarations: List of C structure declarations
        is_update: if set True, override existing structs
    """
    return _call_ida_method(
        session_id, "create_struct_from_c", [declarations, is_update]
    )


# MCP Tools - Comments


@mcp.tool()
def set_comments_at_disassembly(
    session_id: str, items: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Set comments at disassembly addresses

    Args:
        session_id: The session ID
        items: List of {ea: str/int, text: str, repeatable: bool}
    """
    return _call_ida_method(session_id, "set_comments_at_disassembly", items)


@mcp.tool()
def add_pseudocode_comment(
    session_id: str, params: List[Dict]
) -> Dict[str, Any]:
    """Add comment to pseudocode

    Args:
        session_id: The session ID
        params: ['ea':xx,'text':xx,'flag':block or semi]
            ea: Address in the function
            text: Comment text
            flag: Comment type ('block' or 'semi', use 'block' unless user specific)
    """
    return _call_ida_method(
        session_id, "add_pseudocode_comment", params
    )


# MCP Tools - Type Operations


@mcp.tool()
def set_lvar_type(
    session_id: str, items: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Set local variable type in pseudocode

    Args:
        session_id: The session ID
        items: List of dict, [{'ea':str/int, 'var_name':str, 'struct_type':str, 'new_name':str}];
            ea: str/int, function address or name;
            var_name: str, variable name inside function;
            struct_type: str, "structure type to variable";
            new_name: str, this is optianl. the new name of variable
    """
    return _call_ida_method(session_id, "set_lvar_type", items)


# MCP Tools - Code Definition


@mcp.tool()
def define_func(session_id: str, items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Define functions

    Args:
        session_id: The session ID
        items: List of {addr: str/int, name: str}
    """
    return _call_ida_method(session_id, "define_func", items)


@mcp.tool()
def define_code(session_id: str, items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Define code at addresses

    Args:
        session_id: The session ID
        items: List of {addr: str/int}
    """
    return _call_ida_method(session_id, "define_code", items)


@mcp.tool()
def undefine(session_id: str, items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Undefine functions or data at addresses

    Args:
        session_id: The session ID
        items: List of {addr: str/int}
    """
    return _call_ida_method(session_id, "undefine", items)

@mcp.tool()
def find_bytes(session_id: str, patterns:Union[list[str], str], offset:int = 0, limit: int = 1000):
    """Search for byte patterns in the binary (supports wildcards with ??)
        patterns: Byte patterns to search for (e.g. '48 8B ?? ??')
        offset: Skip first N matches (default: 0)
        limit: Max matches per pattern (default: 1000, max: 10000)
    """
    return _call_ida_method(session_id, "find_bytes", [patterns, offset, limit])

@mcp.tool()
def py_eval(session_id: str, code: str) -> Dict[str, Any]:
    """Execute Python code in IDA context.

    Args:
        session_id: The session ID
        code: Python code to execute
    """
    return _call_ida_method(session_id, "py_eval", code)

# Server lifecycle functions
def init_server(database_dir: str):
    """Initialize server with database directory"""
    global db_dir
    db_dir = Path(database_dir)


def run_server(host: str = "0.0.0.0", port: int = 8080, persist_changes: bool = False):
    """Run the MCP server with HTTP transport"""
    global g_persist_changes
    g_persist_changes = persist_changes
    logger = get_logger(g_parent_name)
    logger.info(f"Starting IDA MCP Server on {host}:{port}")
    logger.info(f"Database directory: {db_dir}")
    stop_event = threading.Event()
    monitor = threading.Thread(
        target=_monitor_worker_exits, args=(stop_event,), name="ida-worker-monitor", daemon=True
    )
    monitor.start()
    try:
        mcp.run(
            transport="http",
            host=host,
            port=port,
            path="/mcp",
            stateless_http=True,
            json_response=True,
        )
    finally:
        stop_event.set()
        monitor.join()


def stop_server():
    """Stop the server and close all sessions"""
    logger = get_logger(g_parent_name)
    logger.info("Stopping server...")

    # Close all sessions
    with session_lock:
        active_sessions = list(sessions.items())
        sessions.clear()

    for session_id, session in active_sessions:
        try:
            session.close()
        except Exception as e:
            logger.error(f"Error closing session {session_id}: {e}")
            session.parent_sock.close()

    logger.info("Server stopped")
