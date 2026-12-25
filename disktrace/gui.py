"""Native desktop UI, scan on a cancellable worker; no webview."""
import queue
import threading
from .core import scan,compare,save_json,size_text,Cancelled

BG="#10161e"; PANEL="#1a2634"; LINE="#314353"; TEXT="#e7edf5"
MUTED="#9fadc0"; TEAL="#64d8c6"; AMBER="#f4bd78"


def launch():
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    app=tk.Tk();app.title("DiskTrace");app.geometry("900x650");app.minsize(630,470);app.configure(bg=BG)
    style=ttk.Style(app);style.theme_use("clam")
    style.configure(".",background=BG,foreground=TEXT,font=("Segoe UI",10))
    style.configure("TFrame",background=BG)
    style.configure("Panel.TFrame",background=PANEL)
    style.configure("TButton",background=PANEL,foreground=TEXT,padding=(11,8),relief="flat")
    style.map("TButton",background=[("active",LINE),("disabled",BG)],foreground=[("disabled",MUTED)])
    style.configure("Primary.TButton",background=TEAL,foreground=BG,font=("Segoe UI",10,"bold"),padding=(13,8))
    style.map("Primary.TButton",background=[("active","#93eadc"),("disabled",PANEL)],foreground=[("disabled",MUTED)])
    style.configure("TCheckbutton",background=BG,foreground=TEXT)
    style.configure("Treeview",fieldbackground=PANEL,background=PANEL,foreground=TEXT,rowheight=26,borderwidth=0)
    style.configure("Treeview.Heading",background=LINE,foreground=TEXT,font=("Segoe UI",10,"bold"))
    style.map("Treeview",background=[("selected","#36566d")])
    style.configure("TSpinbox",fieldbackground=PANEL,foreground=TEXT,insertcolor=TEXT)
    shell=ttk.Frame(app,padding=(22,18));shell.pack(fill="both",expand=True)
    head=ttk.Frame(shell);head.pack(fill="x")
    ttk.Label(head,text="DiskTrace",font=("Segoe UI",23,"bold")).pack(side="left")
    status=tk.StringVar(value="●  IDLE")
    status_label=ttk.Label(head,textvariable=status,foreground=MUTED);status_label.pack(side="right",pady=8)
    ttk.Label(shell,text="Selected-folder growth • Read only • No automatic deletion",foreground=MUTED).pack(anchor="w",pady=(0,12))
    selector=ttk.Frame(shell);selector.pack(fill="x")
    chosen=tk.StringVar(value="Choose a folder to monitor…")
    ttk.Label(selector,textvariable=chosen,wraplength=550).pack(side="left",fill="x",expand=True)
    def choose():
        value=filedialog.askdirectory()
        if value:
            chosen.set(value)
            state["folder"]=value
            state["report"]=None
            state["baseline"]=None
            export_btn.configure(state="disabled")
            clear_table()
            growth.set("—");shrink.set("—");total.set("—")
    choose_btn=ttk.Button(selector,text="Choose folder",command=choose);choose_btn.pack(side="right")
    controls=ttk.Frame(shell);controls.pack(fill="x",pady=9)
    observe=tk.BooleanVar(value=False);hash_small=tk.BooleanVar(value=False)
    ttk.Checkbutton(controls,text="Open handle clues (slower)",variable=observe).pack(side="left")
    ttk.Checkbutton(controls,text="SHA-256 ≤ 1 MiB",variable=hash_small).pack(side="left",padx=8)
    wait=tk.StringVar(value="10")
    ttk.Label(controls,text="Watch interval (s)").pack(side="left")
    ttk.Spinbox(controls,from_=1,to=120,width=5,textvariable=wait).pack(side="left",padx=5)

    cards=ttk.Frame(shell);cards.pack(fill="x",pady=(3,8))
    growth=tk.StringVar(value="—");shrink=tk.StringVar(value="—");total=tk.StringVar(value="—")
    for idx,(title,var,accent) in enumerate((("OBSERVED GROWTH",growth,TEAL),("OBSERVED SHRINK",shrink,AMBER),("NET CHANGE",total,"#88bffc"))):
        cards.columnconfigure(idx,weight=1,uniform="cards")
        frame=ttk.Frame(cards,style="Panel.TFrame",padding=(12,9))
        frame.grid(row=0,column=idx,sticky="nsew",padx=(0,8 if idx<2 else 0))
        tk.Frame(frame,bg=accent,height=2).pack(fill="x",pady=(0,8))
        tk.Label(frame,text=title,bg=PANEL,fg=MUTED,font=("Segoe UI",9)).pack(anchor="w")
        tk.Label(frame,textvariable=var,bg=PANEL,fg=TEXT,font=("Segoe UI",19,"bold")).pack(anchor="w")

    row=ttk.Frame(shell);row.pack(fill="x",pady=8)
    start_btn=ttk.Button(row,text="▶  Start watch",style="Primary.TButton",command=lambda:start(True));start_btn.pack(side="left",padx=(0,7))
    once_btn=ttk.Button(row,text="Scan once",command=lambda:start(False));once_btn.pack(side="left",padx=(0,7))
    stop_btn=ttk.Button(row,text="■  Stop / cancel",command=lambda:stop(),state="disabled");stop_btn.pack(side="left")
    export_btn=ttk.Button(row,text="Export report",command=lambda:export(),state="disabled");export_btn.pack(side="right")

    pane=ttk.Frame(shell);pane.pack(fill="both",expand=True)
    table=ttk.Treeview(pane,columns=("name","change","size","clue"),show="headings",height=10)
    for col,name,w in (("name","FILE",330),("change","CHANGE",115),("size","DELTA",100),("clue","OPEN HANDLE CLUE",150)):
        table.heading(col,text=name);table.column(col,width=w,minwidth=60,stretch=col in ("name","clue"))
    table.grid(row=0,column=0,sticky="nsew")
    scroll=ttk.Scrollbar(pane,orient="vertical",command=table.yview);scroll.grid(row=0,column=1,sticky="ns")
    table.configure(yscrollcommand=scroll.set);pane.rowconfigure(0,weight=1);pane.columnconfigure(0,weight=1)
    footer=tk.StringVar(value="Choose a folder and scan it twice, or start watching. Writer identity remains unknown.")
    ttk.Label(shell,textvariable=footer,foreground=MUTED,wraplength=840).pack(anchor="w",pady=(8,0))

    updates=queue.Queue(maxsize=1)
    state=dict(folder=None,baseline=None,report=None,active=False,runid=0,stop=None)
    def clear_table():
        table.delete(*table.get_children())
    def post(runid,kind,data):
        try:updates.put_nowait((runid,kind,data))
        except queue.Full:
            try:updates.get_nowait()
            except queue.Empty:pass
            try:updates.put_nowait((runid,kind,data))
            except queue.Full:pass
    def worker(runid,folder,baseline,stop_event,watch,seconds,hash_limit,handles):
        try:
            if baseline is None:
                baseline=scan(folder,hash_limit=hash_limit,observe=handles,cancel=stop_event.is_set)
                post(runid,"baseline",(baseline,watch))
                if not watch:return
                if stop_event.wait(seconds):return
            while not stop_event.is_set():
                after=scan(folder,hash_limit=hash_limit,observe=handles,cancel=stop_event.is_set)
                report=compare(baseline,after)
                post(runid,"report",(baseline,report,watch))
                if not watch:return
                if stop_event.wait(seconds):return
        except Cancelled:post(runid,"stopped",None)
        except Exception as exc:post(runid,"error",str(exc))
    def controls_busy(busy):
        state["active"]=busy
        for button in (start_btn,once_btn,choose_btn):
            button.configure(state="disabled" if busy else "normal")
        stop_btn.configure(state="normal" if busy else "disabled")
    def start(watch):
        if not state["folder"]:
            messagebox.showwarning("No folder","Choose a folder first.")
            return
        try:
            seconds=int(wait.get())
            if not 1<=seconds<=120: raise ValueError()
        except ValueError:
            messagebox.showerror("Interval","Choose 1–120 seconds.")
            return
        state["stop"]=threading.Event();state["runid"]+=1
        status.set("●  WATCHING" if watch else "●  SCANNING");status_label.configure(foreground=TEAL)
        controls_busy(True);footer.set("Scanning selected folder…")
        threading.Thread(target=worker,daemon=True,args=(state["runid"],state["folder"],state["baseline"],state["stop"],watch,seconds,
                           1024**2 if hash_small.get() else 0,observe.get())).start()
    def stop():
        if state["stop"] is not None:state["stop"].set()
        state["runid"]+=1
        controls_busy(False);status.set("●  STOPPED");status_label.configure(foreground=AMBER)
        footer.set("Stopped/cancelled. Last completed snapshot remains; no source files changed.")
    def export():
        if state["report"] is None:return
        target=filedialog.asksaveasfilename(defaultextension=".json",filetypes=[("JSON report","*.json")])
        if target:
            try:save_json(state["report"],target)
            except OSError as exc:messagebox.showerror("Cannot export",str(exc))
            else:footer.set("Report saved locally; review paths/process names before sharing.")
    def pulse():
        try:rid,kind,data=updates.get_nowait()
        except queue.Empty:pass
        else:
            if rid==state["runid"]:
                if kind=="baseline":
                    baseline,watch=data;state["baseline"]=baseline
                    footer.set(f"Baseline ready • {len(baseline.files)} files • {size_text(baseline.total_bytes)} • {len(baseline.errors)} scan errors")
                    if not watch:controls_busy(False);status.set("●  BASELINE READY")
                elif kind=="report":
                    baseline,report,watch=data;state["baseline"]=baseline;state["report"]=report
                    growth.set(size_text(report["observed_growth_bytes"]));shrink.set(size_text(report["observed_shrink_bytes"]))
                    total.set(size_text(report["net_bytes"]));clear_table()
                    for item in report["changes"][:1000]:
                        clue=", ".join(h["name"]+" ("+h["handle"]+")" for h in item["open_handle_observations"][:3]) or "unknown"
                        table.insert("","end",values=(item["path"],item["change"],size_text(item["delta_bytes"]),clue))
                    count=len(report["changes"])
                    coverage="complete" if report["coverage_complete"] else "INCOMPLETE"
                    footer.set(f"{count} changed files • coverage {coverage} • up to 1000 displayed • writer unknown")
                    export_btn.configure(state="normal")
                    if not watch:controls_busy(False);status.set("●  READY")
                elif kind=="error":
                    controls_busy(False);status.set("●  ERROR");status_label.configure(foreground=AMBER);footer.set(data)
                elif kind=="stopped":
                    controls_busy(False);status.set("●  STOPPED")
        app.after(100,pulse)
    def close():
        if state["stop"] is not None:state["stop"].set()
        app.destroy()
    app.protocol("WM_DELETE_WINDOW",close)
    pulse();app.mainloop()
    return 0
