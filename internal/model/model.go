// Package model 定义跨模块共享的数据模型。
package model

import "time"

// Metric 是一次服务器指标采样。
type Metric struct {
	At          time.Time // 采样时间
	Host        string    // 服务器标识（名称或地址）
	CPUPercent  float64   // CPU 使用率 0-100
	MemPercent  float64   // 内存使用率 0-100
	DiskPercent float64   // 根分区使用率 0-100
	Load1       float64   // 1 分钟平均负载
}
