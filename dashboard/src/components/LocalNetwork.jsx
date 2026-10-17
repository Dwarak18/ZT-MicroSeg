import React from 'react'
import { useQuery } from '@tanstack/react-query'

async function fetchLocalNetwork() {
  const response = await fetch('http://127.0.0.1:8765/snapshot', { cache: 'no-store' })
  if (!response.ok) throw new Error('Local observer unavailable')
  return response.json()
}

export default function LocalNetwork() {
  const { data, isError, isLoading, dataUpdatedAt, refetch, isFetching } = useQuery({
    queryKey: ['local-network'],
    queryFn: fetchLocalNetwork,
    refetchInterval: 15000,
    retry: false
  })

  const otherDevices = data?.devices.filter(device => !device.is_gateway) || []

  return (
    <section className="bg-[#0D111A] border border-gray-800 rounded-xl p-5 shadow-2xl" aria-label="Local network observations">
      <div className="flex flex-wrap items-start justify-between gap-3 mb-4">
        <div>
          <p className="text-[10px] uppercase tracking-wider font-bold text-blue-400">This laptop's Wi-Fi</p>
          <h2 className="text-base font-bold text-gray-100">Devices seen on local network</h2>
          <p className="text-xs text-gray-500 mt-1">From Windows' recent address list. Some may be wired or disconnected.</p>
        </div>
        <button onClick={() => refetch()} disabled={isFetching} className="text-xs px-3 py-1.5 rounded-lg border border-gray-700 bg-gray-900 text-gray-300 hover:text-white disabled:opacity-50">
          {isFetching ? 'Checking…' : 'Refresh'}
        </button>
      </div>

      {isError ? (
        <p className="text-xs text-amber-300 bg-amber-950/20 border border-amber-900/50 rounded-lg p-3">
          Local device list unavailable. On this computer, run <code className="text-gray-200">python scripts/local_network_observer.py</code>, then refresh.
        </p>
      ) : isLoading ? (
        <p className="text-xs text-gray-500">Reading local address list…</p>
      ) : (
        <>
          <div className="flex flex-wrap gap-3 mb-4">
            <div className="bg-gray-900 border border-gray-800 rounded-lg px-4 py-2">
              <span className="block text-2xl font-bold text-blue-300">{otherDevices.length}</span>
              <span className="text-[10px] text-gray-400 uppercase font-semibold">Other addresses seen</span>
            </div>
            <div className="bg-gray-900 border border-gray-800 rounded-lg px-4 py-2">
              <span className="block text-2xl font-bold text-gray-200">{data.approximate_total_including_this_laptop}</span>
              <span className="text-[10px] text-gray-400 uppercase font-semibold">Approx. incl. router &amp; laptop</span>
            </div>
            <div className="self-center text-xs text-gray-500">Your laptop: <span className="font-mono text-gray-300">{data.wifi_ip}</span></div>
          </div>
          <div className="max-h-64 overflow-auto rounded-lg border border-gray-800">
            <table className="w-full text-xs text-left">
              <thead className="sticky top-0 bg-gray-900 text-gray-400 uppercase text-[10px]">
                <tr><th className="px-3 py-2">IP address</th><th className="px-3 py-2">MAC address</th><th className="px-3 py-2">Seen as</th></tr>
              </thead>
              <tbody>
                {data.devices.map(device => (
                  <tr key={device.ip_address} className="border-t border-gray-800/70 text-gray-300">
                    <td className="px-3 py-2 font-mono">{device.ip_address}</td>
                    <td className="px-3 py-2 font-mono">{device.mac_address}</td>
                    <td className="px-3 py-2">{device.is_gateway ? 'Router' : 'Other address'}</td>
                  </tr>
                ))}
                {data.devices.length === 0 && <tr><td colSpan="3" className="px-3 py-4 text-gray-500">No recent neighbors found.</td></tr>}
              </tbody>
            </table>
          </div>
          <p className="text-[10px] text-gray-500 mt-3">Updated {new Date(dataUpdatedAt).toLocaleTimeString()} · Observation only; these devices have no trust score or policy assignment.</p>
        </>
      )}
    </section>
  )
}
