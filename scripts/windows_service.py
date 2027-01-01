import sys
import os
import servicemanager
import socket
import win32event
import win32service
import win32serviceutil
import uvicorn
import threading

class NetBloodWindowsService(win32serviceutil.ServiceFramework):
    _svc_name_ = "NetBloodService"
    _svc_display_name_ = "NetBlood AI-NIDS Service"
    _svc_description_ = "NetBlood Enterprise Network Intrusion Detection & Prevention System"

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self.server_thread = None
        self.is_running = True

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.is_running = False
        win32event.SetEvent(self.hWaitStop)
        try:
            uvicorn.server.Server.should_exit = True
        except Exception:
            pass

    def SvcDoRun(self):
        servicemanager.LogInfoMsg("NetBloodService started successfully.")

        def run_server():
            try:
                uvicorn.run("ai_engine.main:app", host="127.0.0.1", port=8000, log_level="info")
            except Exception as e:
                servicemanager.LogErrorMsg(f"NetBloodService crashed: {str(e)}")

        self.server_thread = threading.Thread(target=run_server, daemon=True)
        self.server_thread.start()

        win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)
        servicemanager.LogInfoMsg("NetBloodService stopped.")

if __name__ == '__main__':
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(NetBloodWindowsService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(NetBloodWindowsService)
