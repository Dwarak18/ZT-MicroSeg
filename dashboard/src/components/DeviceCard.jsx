import React, { useState } from 'react'
import { useDeviceStore } from '../store/deviceStore'
import { submitOverride } from '../api/devices'

const SEGMENT_NAMES = {
  iot_camera: '📹 IoT Camera',
  iot_sensor: '🌡️ IoT Sensor',
  employee_laptop: '💻 Employee Laptop',
  server: '🖥️ App Server',
  quarantine: '☣️ Quarantine',
  blocked: '🚫 Blocked'
}

export default function DeviceCard() {
  const { getSelectedDevice, updateDevice } = useDeviceStore()
  const device = getSelectedDevice()

  const [isOverriding, setIsOverriding] = useState(false)
  const [justification, setJustification] = useState('')
  const [targetSegment, setTargetSegment] = useState('')
  const [targetTrust, setTargetTrust] = useState(1.0)
  const [error, setError] = useState(null)
  const [success, setSuccess] = useState(false)
  const [submitting, setSubmitting] = useState(false)

  if (!device) return null

  async function handleOverrideSubmit(e) {
    e.preventDefault()
    if (justification.length < 10) {
      setError('Justification must be at least 10 characters long')
      return
    }
    
    setError(null)
    setSubmitting(true)
    try {
      const response = await submitOverride(device.device_id, {
        justification,
        segment_id: targetSegment || undefined,
        trust_score: Number(targetTrust)
      })
      
      // Update local state copy of the device
      if (response && response.status === 'override_applied') {
        updateDevice({
          ...device,
          segment_id: response.segment_id || device.segment_id,
          trust_score: typeof response.trust_score === 'number' ? response.trust_score : device.trust_score,
          state: response.state || device.state,
          enforcement_status: response.enforcement_status || device.enforcement_status
        })
        setSuccess(true)
        setTimeout(() => {
          setSuccess(false)
          setIsOverriding(false)
          setJustification('')
        }, 2000)
      }
    } catch (err) {
      setError(err.message)
    } finally {
      setSubmitting(false)
    }
  }

  function getTrustColor(trust) {
    if (trust >= 0.85) return 'text-emerald-400 bg-emerald-950/30 border-emerald-800'
    if (trust >= 0.60) return 'text-blue-400 bg-blue-950/30 border-blue-800'
    if (trust >= 0.40) return 'text-amber-500 bg-amber-950/30 border-amber-900'
    return 'text-red-500 bg-red-950/30 border-red-900'
  }

  return (
    <div className="bg-[#0D111A] border border-gray-800 rounded-xl p-5 shadow-2xl h-full flex flex-col justify-between">
      <div>
        <div className="flex justify-between items-start mb-4">
          <div>
            <span className="text-[10px] uppercase font-bold text-gray-500 tracking-wider">Device Node</span>
            <h2 className="text-base font-bold text-gray-200 mt-0.5">{device.device_type}</h2>
            <p className="text-xs font-mono text-gray-400">{device.device_id}</p>
          </div>
          <div className={`px-2.5 py-1 rounded-md text-xs font-semibold border ${getTrustColor(device.trust_score)}`}>
            {device.segment_id.replace('_', ' ').toUpperCase()}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-4 bg-gray-900/50 border border-gray-800/80 rounded-lg p-3.5 mb-4">
          <div>
            <span className="text-[10px] text-gray-500 font-semibold block uppercase">IP Address</span>
            <span className="text-xs font-mono text-gray-300 font-medium">{device.ip_address}</span>
          </div>
          <div>
            <span className="text-[10px] text-gray-500 font-semibold block uppercase">Operational State</span>
            <span className={`text-xs font-medium ${device.state === 'active' ? 'text-emerald-400' : 'text-red-400'}`}>
              {device.state.toUpperCase()}
            </span>
          </div>
          <div className="col-span-2">
            <span className="text-[10px] text-gray-500 font-semibold block uppercase">Controller status</span>
            <span className={`text-xs font-medium ${device.enforcement_status === 'failed' ? 'text-red-400' : 'text-gray-300'}`}>
              {device.enforcement_status === 'submitted' ? 'Policy submitted' : device.enforcement_status === 'failed' ? 'Controller unavailable or rule failed' : 'Awaiting submission'}
            </span>
          </div>
          <div className="col-span-2 border-t border-gray-800/60 pt-2.5">
            <span className="text-[10px] text-gray-500 font-semibold block uppercase mb-1.5">Trust Level Gauge</span>
            <div className="w-full bg-gray-800 h-2.5 rounded-full overflow-hidden border border-gray-950">
              <div 
                className={`h-full rounded-full transition-all duration-500 ${
                  device.trust_score >= 0.85 ? 'bg-emerald-500' :
                  device.trust_score >= 0.60 ? 'bg-blue-500' :
                  device.trust_score >= 0.40 ? 'bg-amber-500' : 'bg-red-500'
                }`}
                style={{ width: `${device.trust_score * 100}%` }}
              />
            </div>
            <div className="flex justify-between text-[9px] text-gray-500 mt-1 font-mono">
              <span>0.0</span>
              <span>Score = {device.trust_score.toFixed(4)}</span>
              <span>1.0</span>
            </div>
          </div>
        </div>

        {isOverriding ? (
          <form onSubmit={handleOverrideSubmit} className="space-y-3.5 border-t border-gray-800/80 pt-4">
            <h3 className="text-xs font-bold text-gray-300 uppercase tracking-wide">🔧 Admin Policy Override</h3>
            
            <div>
              <label className="text-[10px] text-gray-400 font-semibold uppercase block mb-1">Target Segment</label>
              <select
                value={targetSegment}
                onChange={(e) => setTargetSegment(e.target.value)}
                className="w-full bg-gray-900 border border-gray-800 rounded px-2 py-1.5 text-xs text-gray-200 focus:outline-none focus:border-blue-500"
              >
                <option value="">(Keep Current Segment)</option>
                {Object.entries(SEGMENT_NAMES).map(([id, name]) => (
                  <option key={id} value={id}>{name}</option>
                ))}
              </select>
            </div>

            <div>
              <label className="text-[10px] text-gray-400 font-semibold uppercase block mb-1">Target Trust Score ({Number(targetTrust).toFixed(2)})</label>
              <input
                type="range"
                min="0.0"
                max="1.0"
                step="0.05"
                value={targetTrust}
                onChange={(e) => setTargetTrust(e.target.value)}
                className="w-full h-1.5 bg-gray-800 rounded-lg appearance-none cursor-pointer"
              />
            </div>

            <div>
              <label className="text-[10px] text-gray-400 font-semibold uppercase block mb-1">Justification (Req. 10+ chars)</label>
              <textarea
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                rows="2"
                placeholder="State security rationale..."
                className="w-full bg-gray-900 border border-gray-800 rounded p-2 text-xs text-gray-200 focus:outline-none focus:border-blue-500"
              />
            </div>

            {error && (
              <div className="p-2.5 rounded bg-red-950/20 border border-red-900/50 text-[10px] text-red-400">
                {error}
              </div>
            )}

            {success && (
              <div className="p-2.5 rounded bg-emerald-950/20 border border-emerald-900/50 text-[10px] text-emerald-400">
                ✅ Override applied and SDN updated
              </div>
            )}

            <div className="flex gap-2">
              <button
                type="submit"
                disabled={submitting}
                className="flex-1 bg-blue-600 hover:bg-blue-700 text-white rounded py-1.5 text-xs font-medium disabled:opacity-50"
              >
                {submitting ? 'Applying...' : 'Apply Rules'}
              </button>
              <button
                type="button"
                onClick={() => setIsOverriding(false)}
                className="flex-1 bg-gray-800 hover:bg-gray-700 text-gray-300 rounded py-1.5 text-xs font-medium"
              >
                Cancel
              </button>
            </div>
          </form>
        ) : (
          <button
            onClick={() => {
              setIsOverriding(true)
              setTargetSegment(device.segment_id)
              setTargetTrust(device.trust_score)
            }}
            className="w-full bg-gray-800 hover:bg-gray-700 text-gray-300 border border-gray-700 rounded py-2 text-xs font-semibold shadow transition-all duration-300"
          >
            Modify Policy Enforcement
          </button>
        )}
      </div>
    </div>
  )
}
