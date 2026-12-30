#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    float x, y, z;
    float r, g, b, a;
} Vertex;

static const uint8_t kDummyDxbcVs[16] = {'D','X','B','C',1,0,0,0, 1,2,3,4, 5,6,7,8};
static const uint8_t kDummyDxbcPs[16] = {'D','X','B','C',2,0,0,0, 9,8,7,6, 5,4,3,2};

int main(void) {
    DXGI_SWAP_CHAIN_DESC scd;
    ZeroMemory(&scd, sizeof(scd));
    scd.BufferCount = 1;
    scd.BufferDesc.Width = 128;
    scd.BufferDesc.Height = 96;
    scd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    scd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    scd.OutputWindow = (HWND)(uintptr_t)0x1001;
    scd.SampleDesc.Count = 1;
    scd.Windowed = TRUE;

    IDXGISwapChain *sc = NULL;
    ID3D11Device *dev = NULL;
    ID3D11DeviceContext *ctx = NULL;
    D3D_FEATURE_LEVEL fl = (D3D_FEATURE_LEVEL)0;

    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0,
        D3D11_SDK_VERSION, &scd, &sc, &dev, &fl, &ctx
    );
    if (FAILED(hr) || !sc || !dev || !ctx) {
        printf("D3D11_FAIL create hr=0x%lx\n", (unsigned long)hr);
        return 1;
    }

    ID3D11Texture2D *backbuf = NULL;
    hr = IDXGISwapChain_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&backbuf);
    if (FAILED(hr) || !backbuf) return 2;

    ID3D11RenderTargetView *rtv = NULL;
    hr = ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)backbuf, NULL, &rtv);
    if (FAILED(hr) || !rtv) return 3;

    ID3D11VertexShader *vs = NULL;
    ID3D11PixelShader *ps = NULL;
    hr = ID3D11Device_CreateVertexShader(dev, kDummyDxbcVs, sizeof(kDummyDxbcVs), NULL, &vs);
    if (FAILED(hr) || !vs) return 4;
    hr = ID3D11Device_CreatePixelShader(dev, kDummyDxbcPs, sizeof(kDummyDxbcPs), NULL, &ps);
    if (FAILED(hr) || !ps) return 5;

    D3D11_INPUT_ELEMENT_DESC ied[2];
    ZeroMemory(ied, sizeof(ied));
    ied[0].SemanticName = "POSITION";
    ied[0].Format = DXGI_FORMAT_R32G32B32_FLOAT;
    ied[1].SemanticName = "COLOR";
    ied[1].Format = DXGI_FORMAT_R32G32B32A32_FLOAT;
    ied[1].AlignedByteOffset = 12;
    ID3D11InputLayout *il = NULL;
    hr = ID3D11Device_CreateInputLayout(dev, ied, 2, kDummyDxbcVs, sizeof(kDummyDxbcVs), &il);
    if (FAILED(hr) || !il) return 6;

    Vertex verts[3] = {
        {  0.0f,  0.6f, 0.0f,  1.0f, 0.0f, 0.0f, 1.0f }, /* top red */
        {  0.6f, -0.6f, 0.0f,  0.0f, 1.0f, 0.0f, 1.0f }, /* bottom-right green */
        { -0.6f, -0.6f, 0.0f,  0.0f, 0.0f, 1.0f, 1.0f }, /* bottom-left blue */
    };
    D3D11_BUFFER_DESC bd;
    ZeroMemory(&bd, sizeof(bd));
    bd.ByteWidth = sizeof(verts);
    bd.Usage = D3D11_USAGE_DEFAULT;
    bd.BindFlags = D3D11_BIND_VERTEX_BUFFER;
    D3D11_SUBRESOURCE_DATA init_data;
    ZeroMemory(&init_data, sizeof(init_data));
    init_data.pSysMem = verts;
    ID3D11Buffer *vb = NULL;
    hr = ID3D11Device_CreateBuffer(dev, &bd, &init_data, &vb);
    if (FAILED(hr) || !vb) return 7;

    D3D11_TEXTURE2D_DESC td;
    ZeroMemory(&td, sizeof(td));
    td.Width = 128;
    td.Height = 96;
    td.MipLevels = 1;
    td.ArraySize = 1;
    td.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_STAGING;
    td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ID3D11Texture2D *staging = NULL;
    hr = ID3D11Device_CreateTexture2D(dev, &td, NULL, &staging);
    if (FAILED(hr) || !staging) return 8;

    float clear_rgba[4] = { 0.1f, 0.2f, 0.4f, 1.0f };
    D3D11_VIEWPORT vp = { 0.0f, 0.0f, 128.0f, 96.0f, 0.0f, 1.0f };
    UINT stride = sizeof(Vertex);
    UINT offset = 0;

    ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &rtv, NULL);
    ID3D11DeviceContext_RSSetViewports(ctx, 1, &vp);
    ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, clear_rgba);
    ID3D11DeviceContext_IASetInputLayout(ctx, il);
    ID3D11DeviceContext_IASetVertexBuffers(ctx, 0, 1, &vb, &stride, &offset);
    ID3D11DeviceContext_IASetPrimitiveTopology(ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ID3D11DeviceContext_VSSetShader(ctx, vs, NULL, 0);
    ID3D11DeviceContext_PSSetShader(ctx, ps, NULL, 0);
    ID3D11DeviceContext_Draw(ctx, 3, 0);
    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)staging, (ID3D11Resource *)backbuf);

    D3D11_MAPPED_SUBRESOURCE mapped;
    ZeroMemory(&mapped, sizeof(mapped));
    hr = ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)staging, 0, D3D11_MAP_READ, 0, &mapped);
    if (FAILED(hr) || !mapped.pData) return 9;

    const uint8_t *px = (const uint8_t *)mapped.pData;
    uint32_t pitch = mapped.RowPitch;
    const uint8_t *corner = px + 2 * pitch + 2 * 4;
    const uint8_t *center = px + 48 * pitch + 64 * 4;
    uint64_t fnv = 1469598103934665603ULL;
    for (uint32_t y = 0; y < 96; y++) {
        const uint8_t *row = px + y * pitch;
        for (uint32_t x = 0; x < 128 * 4; x++) {
            fnv ^= (uint64_t)row[x];
            fnv *= 1099511628211ULL;
        }
    }
    ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)staging, 0);
    IDXGISwapChain_Present(sc, 0, 0);

    /* Verify COM AddRef / Release lifecycle */
    ULONG rc_add = ID3D11Buffer_AddRef(vb);
    ULONG rc_rel1 = ID3D11Buffer_Release(vb);
    ULONG rc_rel0 = ID3D11Buffer_Release(vb);
    ID3D11Texture2D_Release(staging);
    ID3D11InputLayout_Release(il);
    ID3D11PixelShader_Release(ps);
    ID3D11VertexShader_Release(vs);
    ID3D11RenderTargetView_Release(rtv);
    ID3D11Texture2D_Release(backbuf);
    ID3D11DeviceContext_Release(ctx);
    ID3D11Device_Release(dev);
    IDXGISwapChain_Release(sc);

    printf("SPECTRA_D3D11_E2E fl=0x%x corner=(%u,%u,%u,%u) center=(%u,%u,%u,%u) fnv=0x%016llx com=(%lu,%lu,%lu)\n",
           (unsigned)fl,
           corner[0], corner[1], corner[2], corner[3],
           center[0], center[1], center[2], center[3],
           (unsigned long long)fnv,
           (unsigned long)rc_add, (unsigned long)rc_rel1, (unsigned long)rc_rel0);

    int ok = (fl == 0xB000U &&
              corner[0] == 25 && corner[1] == 51 && corner[2] == 102 && corner[3] == 255 &&
              (center[0] != corner[0] || center[1] != corner[1] || center[2] != corner[2]) &&
              rc_add == 2 && rc_rel1 == 1 && rc_rel0 == 0);
    return ok ? 0 : 10;
}
