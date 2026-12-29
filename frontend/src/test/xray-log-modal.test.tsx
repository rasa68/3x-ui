import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import XrayLogModal from '@/pages/index/XrayLogModal';
import { HttpUtil, Msg } from '@/utils';
import { renderWithProviders } from './test-utils';

vi.mock('@/hooks/useDatepicker', () => ({ useDatepicker: () => ({ datepicker: 'gregorian' }) }));

async function pickOption(label: string) {
  const option = await waitFor(() => {
    const match = Array.from(
      document.querySelectorAll<HTMLElement>(
        '.ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option',
      ),
    ).find((el) => el.textContent?.trim() === label);
    if (!match) throw new Error(`Option "${label}" not found`);
    return match;
  });
  fireEvent.click(option);
}

describe('XrayLogModal structured filters', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('filters by multiple inbounds and clients with AND / OR match mode', async () => {
    const get = vi.spyOn(HttpUtil, 'get').mockImplementation(async (url) => {
      if (url === '/panel/api/inbounds/options') {
        return new Msg(true, '', [
          { id: 1, tag: 'in-8443-tcp', remark: 'Reality' },
          { id: 2, tag: 'in-2053-ws', remark: '' },
        ]);
      }
      if (url === '/panel/api/clients/userSuggestions') {
        return new Msg(true, '', { emails: ['alice', 'bob'] });
      }
      return new Msg(true, '', []);
    });

    const post = vi.spyOn(HttpUtil, 'post').mockResolvedValue(
      new Msg(true, '', [
        {
          DateTime: '2026-12-29T08:00:00Z',
          FromAddress: '1.2.3.4:1000',
          ToAddress: 'tcp:example.com:443',
          Inbound: 'in-8443-tcp',
          Outbound: 'direct',
          Email: 'alice',
          Event: 0,
        },
      ]),
    );

    renderWithProviders(<XrayLogModal open onClose={() => {}} />);

    await screen.findByText('1.2.3.4:1000');
    expect(get).toHaveBeenCalledWith('/panel/api/inbounds/options', undefined, { silent: true });

    // Open inbound selector and pick two inbounds.
    const inboundSelect = screen.getByRole('combobox', { name: 'Inbounds' });
    fireEvent.mouseDown(inboundSelect);
    await pickOption('Reality (in-8443-tcp)');
    await pickOption('in-2053-ws');

    await waitFor(() =>
      expect(post).toHaveBeenLastCalledWith(
        '/panel/api/server/xraylogs/20',
        expect.objectContaining({
          inbounds: ['in-8443-tcp', 'in-2053-ws'],
          matchMode: 'and',
        }),
      ),
    );

    // Open client selector and pick a panel client.
    const clientSelect = screen.getByRole('combobox', { name: 'Clients' });
    fireEvent.mouseDown(clientSelect);
    await pickOption('alice');

    await waitFor(() =>
      expect(post).toHaveBeenLastCalledWith(
        '/panel/api/server/xraylogs/20',
        expect.objectContaining({
          inbounds: ['in-8443-tcp', 'in-2053-ws'],
          emails: ['alice'],
          matchMode: 'and',
        }),
      ),
    );

    // Switch match mode to OR.
    const modeSelect = screen.getByRole('combobox', { name: 'Inbound and client match mode' });
    fireEvent.mouseDown(modeSelect);
    await pickOption('OR');

    await waitFor(() =>
      expect(post).toHaveBeenLastCalledWith(
        '/panel/api/server/xraylogs/20',
        expect.objectContaining({
          inbounds: ['in-8443-tcp', 'in-2053-ws'],
          emails: ['alice'],
          matchMode: 'or',
        }),
      ),
    );
  });
});
