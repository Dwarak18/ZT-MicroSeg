import { create } from 'zustand'

export const useDeviceStore = create((set, get) => ({
  devices: {}, // MAC -> DeviceRecord
  alerts: [],  // list of alert events
  wsConnected: false,
  selectedDeviceId: null,

  setWsConnected: (connected) => set({ wsConnected: connected }),
  
  selectDevice: (deviceId) => set({ selectedDeviceId: deviceId }),

  setDevices: (deviceList) => {
    const devicesMap = {}
    deviceList.forEach(dev => {
      devicesMap[dev.device_id] = dev
    })
    set({ devices: devicesMap })
  },

  updateDevice: (device) => set((state) => {
    const updatedDevices = { ...state.devices, [device.device_id]: device }
    return { devices: updatedDevices }
  }),

  addAlert: (alert) => set((state) => {
    const updatedAlerts = [alert, ...state.alerts].slice(0, 100) // keep last 100
    return { alerts: updatedAlerts }
  }),

  getDeviceList: () => {
    return Object.values(get().devices)
  },

  getSelectedDevice: () => {
    const { devices, selectedDeviceId } = get()
    return selectedDeviceId ? devices[selectedDeviceId] : null
  }
}))
