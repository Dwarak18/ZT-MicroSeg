// Dashboard API Client Utilities

export async function fetchDevices() {
  const res = await fetch('/api/devices')
  if (!res.ok) {
    throw new Error(`Failed to fetch devices: ${res.statusText}`)
  }
  const data = await res.json()
  return data.devices || []
}

export async function fetchDeviceState(id) {
  const res = await fetch(`/api/devices/${id}/state`)
  if (!res.ok) {
    throw new Error(`Failed to fetch device ${id} state: ${res.statusText}`)
  }
  return await res.json()
}

export async function submitOverride(id, overrideData) {
  const res = await fetch(`/api/devices/${id}/override`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      justification: overrideData.justification,
      segment_id: overrideData.segment_id || undefined,
      trust_score: typeof overrideData.trust_score === 'number' ? overrideData.trust_score : undefined,
      actor: 'dashboard-admin'
    })
  })
  
  if (!res.ok) {
    const errData = await res.json().catch(() => ({}))
    throw new Error(errData.error || `Failed to submit admin override: ${res.statusText}`)
  }
  
  return await res.json()
}
