import React, { useEffect } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useDeviceStore } from './store/deviceStore'
import { useWebSocket } from './hooks/useWebSocket'
import { fetchDevices } from './api/devices'

import SegmentMap from './components/SegmentMap'
import TrustTimeline from './components/TrustTimeline'
import AlertFeed from './components/AlertFeed'
import DeviceCard from './components/DeviceCard'
import LocalNetwork from './components/LocalNetwork'

export default function App() {
  const { setDevices, getDeviceList, wsConnected } = useDeviceStore()
  const devices = getDeviceList()

  // 1. Establish WebSocket stream for real-time updates
  useWebSocket()

  // 2. Fetch initial device catalog from policy-engine
  const { data: initialDevices, isLoading, isError } = useQuery({
    queryKey: ['devices'],
    queryFn: fetchDevices
  })

  // Synchronize initial REST fetch with Zustand store
  useEffect(() => {
    if (initialDevices) {
      setDevices(initialDevices)
    }
  }, [initialDevices, setDevices])

  // Count devices in quarantine / blocked
  const riskDevicesCount = devices.filter(
    d => d.segment_id === 'quarantine' || d.segment_id === 'blocked'
  ).length

  return (
    <div className="min-h-screen bg-[#090C15] text-gray-100 flex flex-col font-sans selection:bg-blue-500/30 selection:text-blue-200">
      
      {/* ── HEADER NAVBAR ────────────────────────────────────────────────────── */}
      <header className="border-b border-gray-800 bg-[#0D111A]/85 backdrop-blur sticky top-0 z-50 px-6 py-4 flex justify-between items-center shadow-md">
        <div className="flex items-center gap-3">
          <span className="text-2xl">🛡️</span>
          <div>
            <h1 className="text-base font-bold tracking-tight bg-gradient-to-r from-blue-400 to-indigo-400 bg-clip-text text-transparent">
              ZT-MicroSeg
            </h1>
            <p className="text-[10px] text-gray-500 font-semibold tracking-wider uppercase">
              Zero Trust Micro-Segmentation Engine
            </p>
          </div>
        </div>

        <div className="flex items-center gap-4">
          {/* Socket status indicator */}
          <div className="flex items-center gap-2 bg-gray-900 border border-gray-800 px-3 py-1.5 rounded-full text-xs font-medium">
            <span className={`w-2.5 h-2.5 rounded-full ${wsConnected ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`} />
            <span className="text-gray-400 font-semibold tracking-wide">
              {wsConnected ? 'STREAM CONNECTED' : 'STREAM DISCONNECTED'}
            </span>
          </div>

          {/* Metric badges */}
          <div className="flex items-center gap-2 text-xs">
            <span className="bg-gray-900 border border-gray-800 text-gray-400 px-3 py-1.5 rounded-lg font-bold">
              ACTIVE NODES: <span className="text-gray-100">{devices.length}</span>
            </span>
            <span className={`px-3 py-1.5 rounded-lg font-bold border ${riskDevicesCount > 0 ? 'bg-red-950/20 border-red-900 text-red-400 animate-pulse' : 'bg-gray-900 border-gray-800 text-gray-400'}`}>
              RISK THREATS: <span>{riskDevicesCount}</span>
            </span>
          </div>
        </div>
      </header>

      {/* ── MAIN DASHBOARD CONTAINER ────────────────────────────────────────── */}
      <main className="flex-1 p-6 grid grid-cols-1 xl:grid-cols-5 gap-6">
        
        {/* Left Column: Network Map (60% width) */}
        <div className="xl:col-span-3 h-full min-h-[500px] flex flex-col gap-6">
          <div className="flex-1">
            <SegmentMap />
          </div>
          <div className="h-auto">
            <AlertFeed />
          </div>
        </div>

        {/* Right Column: Timelines & Cards (40% width) */}
        <div className="xl:col-span-2 flex flex-col gap-6">
          <LocalNetwork />
          {isLoading ? (
            <div className="flex-1 flex items-center justify-center border border-gray-800 bg-[#0D111A] rounded-xl text-gray-500 min-h-[250px]">
              <span className="text-xs font-semibold animate-pulse uppercase tracking-wider">Syncing Device State Catalog...</span>
            </div>
          ) : isError ? (
            <div className="flex-1 flex items-center justify-center border border-red-900 bg-red-950/10 rounded-xl text-red-400 text-xs p-6 min-h-[250px]">
              <span>Connection failed. Make sure the policy-engine is running.</span>
            </div>
          ) : (
            <div className="flex flex-col gap-6 h-full justify-between">
              <div className="flex-1">
                <DeviceCard />
              </div>
              <div className="flex-1">
                <TrustTimeline />
              </div>
            </div>
          )}
        </div>

      </main>

      {/* Footer info bar */}
      <footer className="border-t border-gray-800 bg-[#0D111A]/50 py-3.5 px-6 text-center text-[10px] text-gray-500 font-medium">
        ZT-MicroSeg Enforcement Panel • Powered by OpenFlow 1.3 SDN & Scapy Telemetry
      </footer>
    </div>
  )
}
