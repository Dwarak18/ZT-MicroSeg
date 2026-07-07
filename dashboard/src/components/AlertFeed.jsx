import React, { useEffect, useRef } from 'react'
import { useDeviceStore } from '../store/deviceStore'

export default function AlertFeed() {
  const { alerts } = useDeviceStore()
  const bottomRef = useRef(null)

  useEffect(() => {
    if (bottomRef.current) {
      bottomRef.current.scrollIntoView({ behavior: 'smooth' })
    }
  }, [alerts.length])

  function getSeverityClasses(severity) {
    switch (severity) {
      case 'critical':
        return 'border-l-4 border-red-600 bg-red-950/20 text-red-400'
      case 'major':
        return 'border-l-4 border-orange-500 bg-orange-950/20 text-orange-400'
      case 'minor':
        return 'border-l-4 border-yellow-500 bg-yellow-950/10 text-yellow-500'
      case 'info':
      default:
        return 'border-l-4 border-blue-500 bg-blue-950/10 text-blue-400'
    }
  }

  function getIcon(severity) {
    switch (severity) {
      case 'critical':
        return '🚨'
      case 'major':
        return '⚠️'
      case 'minor':
        return '⚡'
      case 'info':
      default:
        return 'ℹ️'
    }
  }

  return (
    <div className="bg-[#0D111A] border border-gray-800 rounded-xl p-5 shadow-2xl h-full flex flex-col min-h-[250px]">
      <div className="flex justify-between items-center mb-4 border-b border-gray-800 pb-2.5">
        <div className="flex items-center gap-2">
          <span className="text-lg">🔔</span>
          <h3 className="text-sm font-semibold text-gray-300">Live Security Event Feed</h3>
        </div>
        <span className="text-xs bg-gray-800 text-gray-400 px-2 py-0.5 rounded-full font-mono">
          {alerts.length} Events
        </span>
      </div>

      <div className="flex-1 overflow-y-auto max-h-[300px] space-y-2 pr-1">
        {alerts.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full min-h-[150px] text-gray-500 text-xs">
            <span>No alerts recorded yet. Connecting to network telemetry...</span>
          </div>
        ) : (
          alerts.map((alert) => (
            <div
              key={alert.id}
              className={`p-3 rounded-lg text-xs flex justify-between gap-3 items-start transition-all duration-300 ${getSeverityClasses(
                alert.severity
              )}`}
            >
              <div className="flex gap-2">
                <span className="shrink-0">{getIcon(alert.severity)}</span>
                <div>
                  <div className="font-semibold font-mono tracking-tight">{alert.device_id}</div>
                  <div className="text-gray-300 mt-1">{alert.description}</div>
                </div>
              </div>
              <span className="text-[10px] text-gray-500 font-mono shrink-0">
                {new Date(alert.timestamp).toLocaleTimeString([], {
                  hour: '2-digit',
                  minute: '2-digit',
                  second: '2-digit'
                })}
              </span>
            </div>
          ))
        )}
        <div ref={bottomRef} />
      </div>
    </div>
  )
}
