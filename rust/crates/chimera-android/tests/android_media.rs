use chimera_abi::media::{AudioFormat, AudioSink, InputEvent, SurfaceBridge, SurfaceDescriptor};
use chimera_android::{
    InputBridge, RingBufferAudioSink, SoftwareSurfaceBridge, WindowManager, WM_KEYDOWN,
    WM_LBUTTONDOWN, WM_QUIT,
};

#[test]
fn surface_blit_window_pump_and_input_bridge_work_end_to_end() {
    let mut surfaces = SoftwareSurfaceBridge::default();
    let sid = surfaces
        .create_surface(SurfaceDescriptor {
            width: 4,
            height: 4,
            dpi: 320,
        })
        .expect("create surface");
    let frame = vec![0x7Fu8; 4 * 4 * 4];
    surfaces.blit_rgba(sid, &frame).expect("blit");
    surfaces.present(sid).expect("present");
    assert_eq!(surfaces.present_count(sid), Some(1));
    assert_ne!(surfaces.last_frame_hash(sid), Some(0));

    let mut wm = WindowManager::default();
    let hwnd = wm.create_window("Chimera 2D", 4, 4, sid);
    let mut input = InputBridge::default();
    input.dispatch(
        InputEvent::Key {
            vk_code: 0x20,
            pressed: true,
        },
        hwnd,
        &mut wm,
    );
    input.dispatch(
        InputEvent::Pointer {
            x: 2,
            y: 3,
            button_mask: 1,
        },
        hwnd,
        &mut wm,
    );
    input.dispatch(
        InputEvent::GamepadButton {
            index: 0,
            mask: 0x1000,
        },
        hwnd,
        &mut wm,
    );
    wm.post_quit(hwnd, 0);

    assert_eq!(wm.peek_message().unwrap().message, WM_KEYDOWN);
    assert_eq!(wm.peek_message().unwrap().message, WM_LBUTTONDOWN);
    assert_eq!(wm.peek_message().unwrap().message, WM_QUIT);
    assert_eq!(input.xinput_get_state(0).unwrap().buttons, 0x1000);
}

#[test]
fn aaudio_ring_buffer_streams_pcm_and_zero_fills_underrun() {
    let mut sink = RingBufferAudioSink::default();
    let sid = sink
        .open(AudioFormat {
            sample_rate_hz: 48_000,
            channels: 2,
            bits_per_sample: 16,
        })
        .expect("open");
    assert_eq!(sink.write_pcm(sid, &[1, 2, 3, 4]).expect("write"), 4);
    let mut out = [0xFFu8; 8];
    assert_eq!(sink.drain_callback(sid, &mut out).expect("drain"), 4);
    assert_eq!(&out, &[1, 2, 3, 4, 0, 0, 0, 0]);
}
