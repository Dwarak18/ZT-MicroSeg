import React, { useEffect, useRef } from 'react'
import cytoscape from 'cytoscape'
import { useDeviceStore } from '../store/deviceStore'

const SEGMENT_METADATA = {
  iot_camera: { label: '📹 IoT Cameras', color: '#3B82F6' },
  iot_sensor: { label: '🌡️ IoT Sensors', color: '#60A5FA' },
  employee_laptop: { label: '💻 Laptops', color: '#10B981' },
  server: { label: '🖥️ Servers', color: '#8B5CF6' },
  quarantine: { label: '☣️ Quarantine', color: '#EF4444' },
  blocked: { label: '🚫 Blocked Zone', color: '#7F1D1D' }
}

export default function SegmentMap() {
  const containerRef = useRef(null)
  const cyRef = useRef(null)
  const { getDeviceList, selectDevice, selectedDeviceId } = useDeviceStore()
  const devices = getDeviceList()

  useEffect(() => {
    if (!containerRef.current) return

    // 1. Build initial element list including parent compound nodes
    const elements = []

    // Add segment compound nodes (parents)
    Object.keys(SEGMENT_METADATA).forEach(segmentId => {
      elements.push({
        data: {
          id: segmentId,
          label: SEGMENT_METADATA[segmentId].label,
          isParent: true
        }
      })
    })

    // Add device nodes (children)
    devices.forEach(dev => {
      elements.push({
        data: {
          id: dev.device_id,
          label: `${dev.device_type}\n(${dev.ip_address})`,
          parent: dev.segment_id,
          trust: dev.trust_score,
          isParent: false
        }
      })
    })

    // Initialize Cytoscape
    const cy = cytoscape({
      container: containerRef.current,
      elements: elements,
      boxSelectionEnabled: false,
      autounselectify: false,
      style: [
        {
          selector: 'node[?isParent]',
          style: {
            'label': 'data(label)',
            'background-color': '#111827',
            'background-opacity': 0.6,
            'border-width': '2px',
            'border-color': '#4B5563',
            'border-style': 'dashed',
            'text-valign': 'top',
            'text-halign': 'center',
            'font-size': '14px',
            'color': '#9CA3AF',
            'padding': '20px',
            'shape': 'round-rectangle'
          }
        },
        {
          selector: 'node[!isParent]',
          style: {
            'label': 'data(label)',
            'background-color': (node) => {
              const trust = node.data('trust')
              if (trust >= 0.85) return '#10B981' // Green
              if (trust >= 0.60) return '#3B82F6' // Blue
              if (trust >= 0.40) return '#F59E0B' // Yellow
              return '#EF4444' // Red
            },
            'color': '#F3F4F6',
            'text-valign': 'bottom',
            'text-wrap': 'wrap',
            'font-size': '11px',
            'width': '35px',
            'height': '35px',
            'border-width': '3px',
            'border-color': '#1F2937',
            'overlay-color': '#374151',
            'overlay-opacity': 0.2
          }
        },
        {
          selector: 'node:selected',
          style: {
            'border-width': '3px',
            'border-color': '#FFFFFF',
            'background-blacken': 0.2
          }
        }
      ],
      layout: {
        name: 'cose',
        padding: 30,
        nodeOverlap: 20,
        componentSpacing: 100,
        nodeRepulsion: 400000,
        idealEdgeLength: 100,
        refresh: 20,
        fit: true,
        animate: true
      }
    })

    cyRef.current = cy

    // Event listener for node selection
    cy.on('tap', 'node[!isParent]', (evt) => {
      const node = evt.target
      selectDevice(node.id())
    })

    return () => {
      if (cyRef.current) {
        cyRef.current.destroy()
      }
    }
  }, []) // run once on mount

  // Update cytoscape nodes dynamically when device store changes
  useEffect(() => {
    const cy = cyRef.current
    if (!cy) return

    const currentNodes = cy.nodes('[!isParent]')
    const storeDeviceIds = new Set(devices.map(d => d.device_id))

    // 1. Remove nodes no longer in store
    currentNodes.forEach(node => {
      if (!storeDeviceIds.has(node.id())) {
        cy.remove(node)
      }
    })

    // 2. Add or update nodes from store
    devices.forEach(dev => {
      const existingNode = cy.getElementById(dev.device_id)
      if (existingNode.length > 0) {
        // Cytoscape changes compound parents through move(), not data().
        if (existingNode.data('parent') !== dev.segment_id) {
          existingNode.move({ parent: dev.segment_id })
        }
        existingNode.data({
          trust: dev.trust_score,
          label: `${dev.device_type}\n(${dev.ip_address})`
        })
      } else {
        // Add new node
        cy.add({
          group: 'nodes',
          data: {
            id: dev.device_id,
            label: `${dev.device_type}\n(${dev.ip_address})`,
            parent: dev.segment_id,
            trust: dev.trust_score,
            isParent: false
          }
        })
      }
    })

    // Update selection state in map
    cy.nodes().unselect()
    if (selectedDeviceId) {
      cy.getElementById(selectedDeviceId).select()
    }

    // Refresh layout to animate changes
    cy.layout({
      name: 'cose',
      fit: true,
      animate: true,
      randomize: false,
      maxSimulationTime: 500
    }).run()

  }, [devices, selectedDeviceId, selectDevice])

  return (
    <div className="relative w-full h-full bg-[#0D111A] rounded-xl border border-gray-800 shadow-2xl overflow-hidden">
      <div className="absolute top-4 left-4 z-10 bg-gray-900/90 backdrop-blur border border-gray-800 px-3 py-2 rounded-lg text-xs flex gap-4">
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-zt-trusted"></span>
          <span>Score ≥0.85</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-zt-standard"></span>
          <span>Score 0.60–0.85</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-zt-review"></span>
          <span>Score 0.40–0.60</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-zt-quarantine"></span>
          <span>Score &lt;0.40</span>
        </div>
      </div>
      <div ref={containerRef} className="w-full h-full min-h-[450px]" />
    </div>
  )
}
