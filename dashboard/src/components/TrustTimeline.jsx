import React, { useState, useEffect } from 'react'
import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ReferenceLine } from 'recharts'
import { useDeviceStore } from '../store/deviceStore'

export default function TrustTimeline() {
  const { getSelectedDevice } = useDeviceStore()
  const selectedDevice = getSelectedDevice()
  const [history, setHistory] = useState([])
  const classFloors = {
    ip_camera: 0.35, iot_camera: 0.35, camera: 0.35,
    iot_sensor: 0.50, sensor: 0.50, thermostat: 0.50, smart_plug: 0.50,
    windows_laptop: 0.65, employee_laptop: 0.65, laptop: 0.65,
    linux_server: 0.80, server: 0.80
  }

  // Reset or track history when selected device changes
  useEffect(() => {
    if (!selectedDevice) {
      setHistory([])
      return
    }

    // Add initial data point if history is empty
    setHistory([
      {
        time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
        score: selectedDevice.trust_score
      }
    ])
  }, [selectedDevice?.device_id])

  // Append new data points on score change
  useEffect(() => {
    if (!selectedDevice) return

    const timeString = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    
    // Check if the last score in history is different from the current score
    setHistory(prev => {
      const lastItem = prev[prev.length - 1]
      if (lastItem && lastItem.score === selectedDevice.trust_score) {
        return prev
      }
      const updated = [...prev, { time: timeString, score: selectedDevice.trust_score }]
      return updated.slice(-20) // keep last 20 ticks
    })
  }, [selectedDevice?.trust_score])

  if (!selectedDevice) {
    return (
      <div className="flex flex-col items-center justify-center h-full min-h-[300px] border border-gray-800 bg-[#0D111A] rounded-xl text-gray-500 p-6">
        <svg className="w-12 h-12 mb-3 text-gray-600 animate-pulse" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
        </svg>
        <span className="text-sm font-medium">Select a device from the map to monitor its trust timeline</span>
      </div>
    )
  }

  return (
    <div className="bg-[#0D111A] border border-gray-800 rounded-xl p-5 shadow-2xl h-full flex flex-col">
      <div className="flex justify-between items-start mb-4">
        <div>
          <h3 className="text-sm font-semibold text-gray-400">Trust Score Timeline</h3>
          <p className="text-xs text-gray-500 font-mono mt-0.5">{selectedDevice.device_id}</p>
        </div>
        <div className="bg-gray-800/80 px-2.5 py-1 rounded text-xs font-mono font-bold text-emerald-400">
          T = {selectedDevice.trust_score.toFixed(4)}
        </div>
      </div>

      <div className="flex-1 w-full h-[250px] min-h-[220px]">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={history} margin={{ top: 5, right: 5, left: -25, bottom: 0 }}>
            <defs>
              <linearGradient id="trustColor" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.4}/>
                <stop offset="95%" stopColor="#3B82F6" stopOpacity={0.0}/>
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1F2937" />
            <XAxis dataKey="time" stroke="#6B7280" fontSize={10} tickLine={false} />
            <YAxis domain={[0.0, 1.0]} stroke="#6B7280" fontSize={10} tickLine={false} />
            <Tooltip
              contentStyle={{ backgroundColor: '#1F2937', borderColor: '#374151', borderRadius: '8px' }}
              labelClassName="text-gray-400 text-xs font-medium"
              itemStyle={{ color: '#F3F4F6', fontSize: '12px' }}
            />
            
            {/* Reference Boundaries */}
            {classFloors[selectedDevice.device_type] && (
              <ReferenceLine y={classFloors[selectedDevice.device_type]} stroke="#F59E0B" strokeDasharray="3 3" label={{ value: 'Class floor', fill: '#F59E0B', fontSize: 9, position: 'top' }} />
            )}
            <ReferenceLine y={0.20} stroke="#EF4444" strokeDasharray="3 3" label={{ value: 'Blocked', fill: '#EF4444', fontSize: 9, position: 'top' }} />

            <Area type="monotone" dataKey="score" stroke="#3B82F6" strokeWidth={2} fillOpacity={1} fill="url(#trustColor)" />
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <div className="mt-3 flex justify-between text-[10px] text-gray-500 font-medium">
        <span>Time →</span>
        <span>Continuous Session Monitoring</span>
      </div>
    </div>
  )
}
