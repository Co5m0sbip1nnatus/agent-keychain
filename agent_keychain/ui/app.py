"""
The local UI in its own window instead of a browser tab.

Same server, same page: a native web view (WKWebView on macOS) is pointed at a
loopback listener this process starts on an OS-chosen port and stops when the
window closes. The launch token never passes through the default browser, so
it is not exposed to that browser's extensions, history or other tabs.

The window toolkit is an optional dependency (`pip install agent-keychain[app]`);
without it `agent-keychain ui` remains the way in.
"""

import asyncio
import socket
import threading
from typing import Callable, Optional

from aiohttp import web

from agent_keychain.ui import server as ui_server

WINDOW_TITLE = "Agent Keychain"


class BackgroundServer:
    """The UI server on a daemon thread, so the main thread is free for the
    window's event loop (which macOS requires to be the main thread)."""

    def __init__(self, port: int = 0, config_factory: Optional[Callable[[int], ui_server.UiConfig]] = None):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))        # loopback only, never 0.0.0.0
        self.port = self._sock.getsockname()[1]     # the real port, also when 0 was asked
        self.cfg = (config_factory or ui_server._default_config)(self.port)
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._stop: Optional[asyncio.Event] = None
        self._ready = threading.Event()
        self._cancel = threading.Event()   # stop() before the loop exists
        self._error: Optional[BaseException] = None
        self._thread = threading.Thread(target=self._run, name="agent-keychain-ui", daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/#t={self.cfg.token}"

    def start(self, timeout: float = 10.0) -> None:
        """Start serving, or raise with nothing left behind: a server that
        failed or was too slow to start must not come up later with no
        window attached to it."""
        self._thread.start()
        started = self._ready.wait(timeout)
        if started and self._error is None:
            return
        self.stop()
        raise self._error or RuntimeError("the UI server did not start")

    def stop(self, timeout: float = 10.0) -> bool:
        """Stop serving and release the port. Returns False if the server
        thread is still busy after ``timeout`` (a request that has not
        finished); it is a daemon thread, so it cannot outlive the process."""
        self._cancel.set()
        if self._loop is not None and self._stop is not None:
            try:
                self._loop.call_soon_threadsafe(self._stop.set)
            except RuntimeError:    # loop already closed
                pass
        if self._thread.is_alive():
            self._thread.join(timeout)
        stopped = not self._thread.is_alive()
        if stopped:
            self._sock.close()      # idempotent; aiohttp closes it on a clean stop
        return stopped

    def _run(self) -> None:
        try:
            asyncio.run(self._serve())
        except BaseException as exc:    # surfaced by start()
            self._error = exc
            self._ready.set()

    async def _serve(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._stop = asyncio.Event()
        runner = web.AppRunner(ui_server.create_app(self.cfg), access_log=None)
        await runner.setup()
        try:
            if self._cancel.is_set():
                return
            await web.SockSite(runner, self._sock).start()
            self._ready.set()
            if self._cancel.is_set():
                return
            await self._stop.wait()
        finally:
            await runner.cleanup()


def run_app(port: int = 0, on_window: Optional[Callable] = None) -> int:
    """Open the UI in a native window; returns when the window is closed.

    ``on_window(window)`` runs on a worker thread once the window exists (the
    self-check uses it to read the rendered page and close the window).
    """
    try:
        import webview
    except ImportError:
        print("The app window needs an optional dependency:\n"
              "  pip install 'agent-keychain[app]'\n"
              "Or use the browser version: agent-keychain ui")
        return 1
    try:
        server = BackgroundServer(port)
        server.start()
    except OSError as exc:
        print(f"Error: could not listen on 127.0.0.1:{port} ({exc.strerror or exc}).")
        return 1
    except RuntimeError as exc:
        print(f"Error: {exc}.")
        return 1
    try:
        window = webview.create_window(WINDOW_TITLE, server.url, width=1180, height=760,
                                       min_size=(860, 540), text_select=True)
        # private_mode: nothing (cookies, storage, the token) is kept on disk
        # by the web view between launches.
        if on_window is not None:
            webview.start(on_window, (window,), private_mode=True)
        else:
            webview.start(private_mode=True)
    finally:
        if not server.stop():
            print("Note: a request was still in progress when the window closed; it ends with this process.")
    return 0
