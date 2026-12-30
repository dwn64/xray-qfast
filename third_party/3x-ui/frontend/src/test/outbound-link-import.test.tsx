import type { ReactNode } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';

import OutboundFormModal from '@/pages/xray/outbounds/OutboundFormModal';
import { ThemeProvider } from '@/hooks/useTheme';
import { AntdRootConfig } from '@/i18n/AntdRootConfig';
import { HttpUtil, Msg } from '@/utils';

const LINK = 'trojan://secret@example.com:8443?security=tls&sni=example.com#edge';
const REFUSAL = 'Invalid share link (unsupported link scheme)';
const PARSED = {
  tag: 'edge',
  protocol: 'trojan',
  settings: { address: 'example.com', port: 8443, password: 'secret' },
  streamSettings: {
    network: 'tcp',
    security: 'tls',
    tcpSettings: { header: { type: 'none' } },
    tlsSettings: { serverName: 'example.com' },
  },
};
const OUTBOUND_A = { protocol: 'freedom', tag: 'direct-a', settings: {} };
const OUTBOUND_B = { protocol: 'freedom', tag: 'direct-b', settings: {} };

function Providers({ children }: { children: ReactNode }) {
  return (
    <AntdRootConfig>
      <ThemeProvider>{children}</ThemeProvider>
    </AntdRootConfig>
  );
}

function modal(
  open: boolean,
  outbound: Record<string, unknown> | null = null,
  onConfirm: (outbound: Record<string, unknown>) => void = () => {},
) {
  return (
    <OutboundFormModal
      open={open}
      outbound={outbound}
      existingTags={[]}
      onClose={() => {}}
      onConfirm={onConfirm}
    />
  );
}

interface PendingParse {
  signal: AbortSignal;
  answer: (msg: Msg) => void;
}

// Each parse answers only when the test says so, the way a slow panel would.
function deferParses() {
  const pending: PendingParse[] = [];
  const post = vi.spyOn(HttpUtil, 'post').mockImplementation(
    (_url, _data, options) =>
      new Promise((resolve) => {
        pending.push({ signal: options!.signal!, answer: resolve as (msg: Msg) => void });
      }),
  );
  return { post, pending };
}

async function answer(parse: PendingParse, msg: Msg) {
  await act(async () => parse.answer(msg));
}

function input(label: string) {
  return screen.getByLabelText(label) as HTMLInputElement;
}

function okButton() {
  return document.querySelector('.ant-modal-footer .ant-btn-primary') as HTMLButtonElement;
}

async function importLink(link: string, pending: PendingParse[]) {
  const sent = pending.length;
  fireEvent.click(screen.getByRole('tab', { name: 'JSON' }));
  fireEvent.change(input('Link'), { target: { value: link } });
  fireEvent.click(screen.getByRole('button', { name: /Import/ }));
  await waitFor(() => expect(pending).toHaveLength(sent + 1));
  return pending[sent];
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('OutboundFormModal link import', () => {
  it('fills the form with the outbound the server parsed from the link', async () => {
    const { post, pending } = deferParses();
    render(modal(true), { wrapper: Providers });

    const parse = await importLink(`  ${LINK}  `, pending);
    await answer(parse, new Msg(true, '', PARSED));

    await waitFor(() => expect(input('Tag').value).toBe('edge'));
    expect(post).toHaveBeenCalledWith(
      '/panel/api/xray/parseOutboundLink',
      { link: LINK, includeProxy: 'true' },
      { signal: parse.signal, silent: true },
    );
    expect(screen.getByRole('tab', { name: 'Basics' }).getAttribute('aria-selected')).toBe('true');
    expect(input('Address').value).toBe('example.com');
    expect(input('Password').value).toBe('secret');
    expect(await screen.findByText('Link imported successfully')).toBeTruthy();
  });

  it('imports a qfast:// link into the outbound form and saves the full qfast outbound', async () => {
    const qfastLink = 'qfast://my%20pass@qf.example.com:8443?priority=bandwidth&mtu=1400#qf-edge';
    const qfastParsed = {
      tag: 'qf-edge',
      protocol: 'qfast',
      settings: { address: 'qf.example.com', port: 8443, psk: 'my pass' },
      streamSettings: {
        network: 'qfast',
        security: 'none',
        qfastSettings: { cipher: 'aegis-128l', priority: 'bandwidth', mtu: 1400 },
      },
    };
    const onConfirm = vi.fn();
    const { post, pending } = deferParses();
    render(modal(true, null, onConfirm), { wrapper: Providers });

    const parse = await importLink(qfastLink, pending);
    await answer(parse, new Msg(true, '', qfastParsed));

    await waitFor(() => expect(input('Tag').value).toBe('qf-edge'));
    expect(post).toHaveBeenCalledWith(
      '/panel/api/xray/parseOutboundLink',
      { link: qfastLink, includeProxy: 'true' },
      { signal: parse.signal, silent: true },
    );
    expect(screen.getByRole('tab', { name: 'Basics' }).getAttribute('aria-selected')).toBe('true');
    expect(input('Address').value).toBe('qf.example.com');
    expect(input('Pre-Shared Key (PSK)').value).toBe('my pass');
    expect(await screen.findByText('Link imported successfully')).toBeTruthy();

    await act(async () => {
      fireEvent.click(okButton());
    });
    await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(1));
    expect(onConfirm.mock.calls[0][0]).toEqual(qfastParsed);
  });

  it('omits all advanced qfast parameters when left untouched even after expanding Advanced tuning', async () => {
    const minimalLink = 'qfast://plain-secret@qf.example.com:443#qf-default';
    const minimalParsed = {
      tag: 'qf-default',
      protocol: 'qfast',
      settings: { address: 'qf.example.com', port: 443, psk: 'plain-secret' },
      streamSettings: {
        network: 'qfast',
        security: 'none',
        qfastSettings: { cipher: 'aegis-128l', priority: 'zero-retx' },
      },
    };
    const onConfirm = vi.fn();
    const { pending } = deferParses();
    render(modal(true, null, onConfirm), { wrapper: Providers });

    const parse = await importLink(minimalLink, pending);
    await answer(parse, new Msg(true, '', minimalParsed));
    await waitFor(() => expect(input('Tag').value).toBe('qf-default'));

    // Expanding the Advanced tuning Collapse without editing any control must not inject defaults.
    fireEvent.click(screen.getByText('Advanced Tuning (CC / FEC / Limits / Windows)'));
    await waitFor(() => expect(screen.getByLabelText('Congestion Control')).toBeTruthy());

    await act(async () => {
      fireEvent.click(okButton());
    });
    await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(1));
    expect(JSON.parse(JSON.stringify(onConfirm.mock.calls[0][0]))).toEqual(minimalParsed);
  });

  it('imports a qfastv2:// link into the outbound form and saves the full qfastv2 outbound', async () => {
    const qfastV2Link =
      'qfastv2://my%20pass@qf2.example.com:8443?priority=bandwidth&max_mtu=1360#qf2-edge';
    const qfastV2Parsed = {
      tag: 'qf2-edge',
      protocol: 'qfastv2',
      settings: { address: 'qf2.example.com', port: 8443, psk: 'my pass' },
      streamSettings: {
        network: 'qfastv2',
        security: 'none',
        qfastv2Settings: { cipher: 'aegis-128l', priority: 'bandwidth', maxMTU: 1360 },
      },
    };
    const onConfirm = vi.fn();
    const { post, pending } = deferParses();
    render(modal(true, null, onConfirm), { wrapper: Providers });

    const parse = await importLink(qfastV2Link, pending);
    await answer(parse, new Msg(true, '', qfastV2Parsed));

    await waitFor(() => expect(input('Tag').value).toBe('qf2-edge'));
    expect(post).toHaveBeenCalledWith(
      '/panel/api/xray/parseOutboundLink',
      { link: qfastV2Link, includeProxy: 'true' },
      { signal: parse.signal, silent: true },
    );
    expect(screen.getByRole('tab', { name: 'Basics' }).getAttribute('aria-selected')).toBe('true');
    expect(input('Address').value).toBe('qf2.example.com');
    expect(input('Pre-Shared Key (PSK)').value).toBe('my pass');
    expect(await screen.findByText('Link imported successfully')).toBeTruthy();

    await act(async () => {
      fireEvent.click(okButton());
    });
    await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(1));
    expect(onConfirm.mock.calls[0][0]).toEqual(qfastV2Parsed);
  });

  it('omits all advanced qfastv2 parameters when left untouched even after expanding Advanced tuning', async () => {
    const minimalLink = 'qfastv2://plain-v2-secret@qf2.example.com:443#qf2-default';
    const minimalParsed = {
      tag: 'qf2-default',
      protocol: 'qfastv2',
      settings: { address: 'qf2.example.com', port: 443, psk: 'plain-v2-secret' },
      streamSettings: {
        network: 'qfastv2',
        security: 'none',
        qfastv2Settings: { cipher: 'aegis-128l', priority: 'zero-retx' },
      },
    };
    const onConfirm = vi.fn();
    const { pending } = deferParses();
    render(modal(true, null, onConfirm), { wrapper: Providers });

    const parse = await importLink(minimalLink, pending);
    await answer(parse, new Msg(true, '', minimalParsed));
    await waitFor(() => expect(input('Tag').value).toBe('qf2-default'));

    fireEvent.click(screen.getByText('Advanced Tuning (CC / FEC / Limits / Windows)'));
    await waitFor(() => expect(screen.getByLabelText('Congestion Control')).toBeTruthy());

    await act(async () => {
      fireEvent.click(okButton());
    });
    await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(1));
    expect(JSON.parse(JSON.stringify(onConfirm.mock.calls[0][0]))).toEqual(minimalParsed);
  });

  it('locks the form and the save button until the server answers', async () => {
    const { post, pending } = deferParses();
    render(modal(true), { wrapper: Providers });

    const parse = await importLink(LINK, pending);
    expect(okButton().disabled).toBe(true);
    expect(input('Link').disabled).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: /Import/ }));
    fireEvent.click(okButton());
    expect(post).toHaveBeenCalledTimes(1);

    await answer(parse, new Msg(true, '', PARSED));
    expect(okButton().disabled).toBe(false);
    expect(input('Tag').disabled).toBe(false);
  });

  it('keeps the link and the form when the server refuses the link', async () => {
    const { pending } = deferParses();
    render(modal(true), { wrapper: Providers });
    fireEvent.change(input('Tag'), { target: { value: 'kept' } });

    const parse = await importLink('foo://example.com', pending);
    await answer(parse, new Msg(false, REFUSAL));

    expect(await screen.findByText(REFUSAL)).toBeTruthy();
    expect(input('Link').value).toBe('foo://example.com');
    expect(input('Link').disabled).toBe(false);
    expect(okButton().disabled).toBe(false);
    fireEvent.click(screen.getByRole('tab', { name: 'Basics' }));
    expect(input('Tag').value).toBe('kept');
  });

  it('drops an answer that arrives after the modal was closed and reopened', async () => {
    const { pending } = deferParses();
    const view = render(modal(true), { wrapper: Providers });
    const parse = await importLink(LINK, pending);

    view.rerender(modal(false));
    view.rerender(modal(true));
    expect(parse.signal.aborted).toBe(true);
    await answer(parse, new Msg(true, '', PARSED));

    expect(input('Tag').value).toBe('');
    expect(screen.queryByText('Link imported successfully')).toBeNull();
    expect(okButton().disabled).toBe(false);
    fireEvent.click(screen.getByRole('tab', { name: 'JSON' }));
    expect(input('Link').value).toBe('');
  });

  it('drops an answer meant for the outbound edited before', async () => {
    const { pending } = deferParses();
    const view = render(modal(true, OUTBOUND_A), { wrapper: Providers });
    const parse = await importLink(LINK, pending);

    view.rerender(modal(true, OUTBOUND_B));
    expect(parse.signal.aborted).toBe(true);
    await answer(parse, new Msg(true, '', PARSED));

    expect(input('Tag').value).toBe('direct-b');
    expect(screen.queryByText('Link imported successfully')).toBeNull();
    expect(okButton().disabled).toBe(false);
  });
});
