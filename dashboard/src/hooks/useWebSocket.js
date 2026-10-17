import { useEffect, useRef } from 'react'
import { useDeviceStore } from '../store/deviceStore'

export function useWebSocket() {
  const wsRef = useRef(null)
  const reconnectTimeoutRef = useRef(null)
  const { setWsConnected, updateDevice, addAlert } = useDeviceStore()

  useEffect(() => {
    function connect() {
      // Connect using dynamic host resolution (works in dev proxy and production)
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
      const host = window.location.host
      // Vite development server proxy routes /ws to the Node backend
      const wsUrl = `${protocol}//${host}/ws`

      console.log(`Connecting to WebSocket: ${wsUrl}`)
      const ws = new WebSocket(wsUrl)
      wsRef.current = ws

      ws.onopen = () => {
        console.log('WebSocket connection established')
        setWsConnected(true)
      }

      ws.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data)
          console.log('WebSocket payload received:', payload)

          if (payload.type === 'CONNECTED') {
            console.log('Server welcome:', payload.message)
          }

          if (payload.type === 'DEVICE_UPDATE') {
            const newDevice = payload.data
            const previousDevice = useDeviceStore.getState().devices[newDevice.device_id]

            // Check if there was an interesting state or score transition
            if (previousDevice) {
              if (previousDevice.segment_id !== newDevice.segment_id) {
                addAlert({
                  id: `${newDevice.device_id}-${Date.now()}`,
                  device_id: newDevice.device_id,
                  type: 'SEGMENT_CHANGE',
                  severity: newDevice.segment_id === 'blocked' || newDevice.segment_id === 'quarantine' ? 'critical' : 'minor',
                  description: `Device transitioned from segment ${previousDevice.segment_id} to ${newDevice.segment_id}`,
                  timestamp: new Date().toISOString()
                })
              } else if (newDevice.trust_score < previousDevice.trust_score) {
                const diff = (previousDevice.trust_score - newDevice.trust_score).toFixed(4)
                addAlert({
                  id: `${newDevice.device_id}-${Date.now()}`,
                  device_id: newDevice.device_id,
                  type: 'TRUST_DECAY',
                  severity: diff > 0.15 ? 'major' : 'minor',
                  description: `Trust score decayed by -${diff} (Current: ${newDevice.trust_score.toFixed(4)})`,
                  timestamp: new Date().toISOString()
                })
              } else if (newDevice.trust_score > previousDevice.trust_score) {
                addAlert({
                  id: `${newDevice.device_id}-${Date.now()}`,
                  device_id: newDevice.device_id,
                  type: 'TRUST_RECOVERY',
                  severity: 'info',
                  description: `Trust score recovered to ${newDevice.trust_score.toFixed(4)}`,
                  timestamp: new Date().toISOString()
                })
              }
            } else {
              // Genesis registration
              addAlert({
                id: `${newDevice.device_id}-${Date.now()}`,
                device_id: newDevice.device_id,
                type: 'DEVICE_REGISTERED',
                severity: 'info',
                description: `New ${newDevice.device_type} registered in segment ${newDevice.segment_id}`,
                timestamp: new Date().toISOString()
              })
            }

            // Update local state store
            updateDevice(newDevice)
          }
        } catch (err) {
          console.error('Error parsing WebSocket message:', err)
        }
      }

      ws.onclose = () => {
        console.log('WebSocket disconnected; retrying in 3 seconds...')
        setWsConnected(false)
        reconnectTimeoutRef.current = setTimeout(connect, 3000)
      }

      ws.onerror = (err) => {
        console.error('WebSocket error:', err)
        ws.close()
      }
    }

    connect()

    return () => {
      if (wsRef.current) {
        wsRef.current.close()
      }
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current)
      }
    }
  }, [updateDevice, addAlert, setWsConnected])

  return { connected: wsRef.current?.readyState === WebSocket.OPEN }
}
