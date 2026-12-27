package report

import (
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"html/template"
	"os"
	"time"
)

// ExportInspectionHTML writes a self-contained, escaped HTML report.
func ExportInspectionHTML(path string, results []model.Inspection) error {
	const page = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LinuxOps 服务器巡检报告</title>
<style>body{margin:0;background:#10151d;color:#e6edf5;font:14px/1.6 "Segoe UI",sans-serif}main{max-width:1100px;margin:36px auto;padding:0 22px}h1{font-size:26px}h2{font-size:18px;color:#9cc4ff;margin-top:28px}.meta,.muted{color:#9aa8ba}.card{background:#192330;border:1px solid #2b3b4e;border-radius:10px;padding:18px;margin:14px 0;overflow:auto}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}.item{background:#202d3c;border-radius:7px;padding:12px}.k{color:#9aa8ba;font-size:12px}.v{white-space:pre-wrap;overflow-wrap:anywhere}table{border-collapse:collapse;width:100%;min-width:600px}td,th{text-align:left;padding:8px;border-bottom:1px solid #344354;white-space:pre-wrap}th{color:#9cc4ff}.warn{color:#ffbf69}@media print{body{background:white;color:#111}.card,.item{background:white;border-color:#ccc}.muted,.k{color:#555}}</style></head><body><main><h1>LinuxOps 服务器巡检报告</h1><p class="meta">报告生成时间：{{.Now}}</p>{{range .Results}}<section class="card"><h2>{{.ServerName}}（{{.ServerID}}）</h2><p class="meta">地址：{{.Address}}　采集时间：{{.CollectedAt}}</p><div class="grid"><div class="item"><div class="k">主机名</div><div class="v">{{.Hostname}}</div></div><div class="item"><div class="k">操作系统</div><div class="v">{{.OS}}</div></div><div class="item"><div class="k">内核</div><div class="v">{{.Kernel}}</div></div><div class="item"><div class="k">CPU 核心</div><div class="v">{{.CPU}}</div></div><div class="item"><div class="k">负载</div><div class="v">{{.Load}}</div></div><div class="item"><div class="k">可用更新</div><div class="v">{{.Updates}}</div></div></div><h2>内存</h2><div class="v">{{.Memory}}</div><h2>磁盘使用</h2><div class="v">{{.Disk}}</div><h2>Inode 使用</h2><div class="v">{{.Inodes}}</div><h2>失败的 systemd 单元</h2><div class="v">{{if .FailedUnits}}{{.FailedUnits}}{{else}}未发现失败单元{{end}}</div>{{if .Warnings}}<h2 class="warn">巡检提示</h2><ul>{{range .Warnings}}<li class="warn">{{.}}</li>{{end}}</ul>{{end}}</section>{{else}}<p>没有可展示的巡检数据。</p>{{end}}</main></body></html>`
	t, err := template.New("inspection").Parse(page)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return err
	}
	if err = t.Execute(f, struct {
		Now     string
		Results []model.Inspection
	}{time.Now().Format("2006-01-02 15:04:05"), results}); err != nil {
		return err
	}
	return f.Sync()
}
