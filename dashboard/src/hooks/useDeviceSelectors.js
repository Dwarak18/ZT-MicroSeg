import { useEffect, useRef, useCallback, useState } from 'react'
import useDeviceStore from '../store/deviceStore.js'

/**
 * useSelectedDevice — Derived hook for the detail panel.
 * Returns the currently selected device record from the store.
 */
export function useSelectedDevice() {
  return useDeviceStore((state) =>
    state.selectedId ? state.devices.get(state.selectedId) ?? null : null
  )
}

/**
 * useDeviceList — Returns all devices as a sorted array.
 * Stable reference — only re-renders when device map changes.
 */
export function useDeviceList() {
  return useDeviceStore((state) =>
    Array.from(state.devices.values()).sort(
      (a, b) => a.trust_score - b.trust_score
    )
  )
}
