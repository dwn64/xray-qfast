import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, Collapse, Form, Input, InputNumber, Space, Switch } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { useFormContext, useWatch } from 'react-hook-form';

import { NativeSelect } from '@/components/form/NativeSelect';
import { FormField, rhfZodValidate } from '@/components/form/rhf';
import {
  QFASTV2_CIPHERS,
  QFASTV2_PRIORITIES,
  QFastV2StreamSettingsSchema,
} from '@/schemas/protocols/stream/qfastv2';
import { RandomUtil } from '@/utils';

const QS = ['streamSettings', 'qfastv2Settings'] as const;
const FEC = ['streamSettings', 'qfastv2Settings', 'fec'] as const;
const MIB = 1048576;

export function QFastV2SettingsFields() {
  const { t } = useTranslation();
  const uid = useId();
  const { setValue } = useFormContext();
  return (
    <Form.Item htmlFor={`${uid}-psk`} label={t('pages.inbounds.form.qfastv2.psk')}>
      <Space.Compact block>
        <FormField name={['settings', 'psk']} noStyle>
          <Input id={`${uid}-psk`} style={{ width: 'calc(100% - 32px)' }} />
        </FormField>
        <Button
          aria-label={t('regenerate')}
          icon={<ReloadOutlined aria-hidden />}
          onClick={() => setValue('settings.psk', RandomUtil.randomSeq(32))}
        />
      </Space.Compact>
    </Form.Item>
  );
}

export default function QFastV2StreamFields({
  side = 'inbound',
}: {
  side?: 'inbound' | 'outbound';
} = {}) {
  const { t } = useTranslation();
  const uid = useId();
  const { control, setValue } = useFormContext();

  const congestion = (useWatch({ control, name: 'streamSettings.qfastv2Settings.congestion' }) ??
    '') as string;
  const fecMode = (useWatch({ control, name: 'streamSettings.qfastv2Settings.fec.mode' }) ??
    '') as string;
  const streamWinBytes = useWatch({
    control,
    name: 'streamSettings.qfastv2Settings.streamReceiveWindow',
  }) as number | undefined;
  const connWinBytes = useWatch({
    control,
    name: 'streamSettings.qfastv2Settings.connReceiveWindow',
  }) as number | undefined;

  const streamWinMiB =
    typeof streamWinBytes === 'number' && streamWinBytes >= MIB
      ? Math.round(streamWinBytes / MIB)
      : 0;
  const connWinMiB =
    typeof connWinBytes === 'number' && connWinBytes >= MIB ? Math.round(connWinBytes / MIB) : 0;

  return (
    <>
      <FormField
        name={[...QS, 'cipher']}
        label={t('pages.inbounds.form.qfastv2.cipher')}
        tooltip={t('pages.inbounds.form.qfastv2.cipherHelp')}
      >
        <NativeSelect options={QFASTV2_CIPHERS.map((c) => ({ value: c, label: c }))} />
      </FormField>

      <FormField
        name={[...QS, 'priority']}
        label={t('pages.inbounds.form.qfastv2.priority')}
        tooltip={t('pages.inbounds.form.qfastv2.priorityHelp')}
      >
        <NativeSelect
          options={[
            ...QFASTV2_PRIORITIES.map((p) => ({
              value: p,
              label: t(`pages.inbounds.form.qfastv2.priorityOptions.${p}`),
            })),
          ]}
        />
      </FormField>

      <FormField
        name={[...QS, 'maxMTU']}
        label={t('pages.inbounds.form.qfastv2.maxMtu')}
        tooltip={t('pages.inbounds.form.qfastv2.maxMtuHelp')}
        transform={{ output: (v) => (v == null ? undefined : v) }}
        rules={{ validate: rhfZodValidate(QFastV2StreamSettingsSchema.shape.maxMTU) }}
      >
        <InputNumber min={0} max={1452} placeholder="0 (1452)" style={{ width: '100%' }} />
      </FormField>

      <Collapse
        ghost
        items={[
          {
            key: 'advanced',
            label: t('pages.inbounds.form.qfastv2.advancedTuning'),
            children: (
              <>
                <FormField
                  name={[...QS, 'congestion']}
                  label={t('pages.inbounds.form.qfastv2.congestion')}
                >
                  <NativeSelect
                    options={[
                      { value: '', label: t('pages.inbounds.form.qfastv2.followPriority') },
                      { value: 'auto', label: 'auto (BBRv3-QFast)' },
                      { value: 'brutal', label: 'brutal' },
                      { value: 'reno', label: 'reno' },
                    ]}
                  />
                </FormField>

                <FormField name={[...QS, 'upMbps']} label={t('pages.inbounds.form.qfastv2.upMbps')}>
                  <InputNumber min={0} placeholder="0" style={{ width: '100%' }} />
                </FormField>

                <FormField
                  name={[...QS, 'downMbps']}
                  label={t('pages.inbounds.form.qfastv2.downMbps')}
                >
                  <InputNumber min={0} placeholder="0" style={{ width: '100%' }} />
                </FormField>

                {congestion === 'brutal' && (
                  <FormField
                    name={[...QS, 'brutalLossComp']}
                    label={t('pages.inbounds.form.qfastv2.brutalLossComp')}
                    valueProp="checked"
                  >
                    <Switch />
                  </FormField>
                )}

                <FormField name={[...FEC, 'mode']} label={t('pages.inbounds.form.qfastv2.fecMode')}>
                  <NativeSelect
                    options={[
                      { value: '', label: t('pages.inbounds.form.qfastv2.followPriority') },
                      { value: 'auto', label: 'auto' },
                      { value: 'off', label: 'off' },
                    ]}
                  />
                </FormField>

                {fecMode !== 'off' && (
                  <FormField
                    name={[...FEC, 'maxOverhead']}
                    label={t('pages.inbounds.form.qfastv2.fecMaxOverhead')}
                  >
                    <InputNumber min={0} max={100} placeholder="0" style={{ width: '100%' }} />
                  </FormField>
                )}

                <FormField
                  name={[...QS, 'replayWindowSec']}
                  label={t('pages.inbounds.form.qfastv2.replayWindowSec')}
                >
                  <InputNumber min={0} max={86400} placeholder="300" style={{ width: '100%' }} />
                </FormField>

                <FormField
                  name={[...QS, 'keepAliveSec']}
                  label={t('pages.inbounds.form.qfastv2.keepAliveSec')}
                >
                  <InputNumber min={0} max={600} placeholder="10" style={{ width: '100%' }} />
                </FormField>

                <FormField
                  name={[...QS, 'idleTimeoutSec']}
                  label={t('pages.inbounds.form.qfastv2.idleTimeoutSec')}
                >
                  <InputNumber min={0} max={3600} placeholder="30" style={{ width: '100%' }} />
                </FormField>

                <FormField
                  name={[...QS, 'udpIdleTimeoutSec']}
                  label={t('pages.inbounds.form.qfastv2.udpIdleTimeoutSec')}
                >
                  <InputNumber min={0} max={3600} placeholder="60" style={{ width: '100%' }} />
                </FormField>

                <Form.Item
                  htmlFor={`${uid}-swin`}
                  label={t('pages.inbounds.form.qfastv2.streamReceiveWindowMiB')}
                >
                  <InputNumber
                    id={`${uid}-swin`}
                    min={0}
                    max={256}
                    value={streamWinMiB > 0 ? streamWinMiB : null}
                    placeholder="0"
                    style={{ width: '100%' }}
                    onChange={(v) => {
                      const mib = typeof v === 'number' && Number.isFinite(v) ? Math.max(0, v) : 0;
                      setValue(
                        'streamSettings.qfastv2Settings.streamReceiveWindow',
                        mib > 0 ? mib * MIB : undefined,
                      );
                    }}
                  />
                </Form.Item>

                <Form.Item
                  htmlFor={`${uid}-cwin`}
                  label={t('pages.inbounds.form.qfastv2.connReceiveWindowMiB')}
                >
                  <InputNumber
                    id={`${uid}-cwin`}
                    min={0}
                    max={512}
                    value={connWinMiB > 0 ? connWinMiB : null}
                    placeholder="0"
                    style={{ width: '100%' }}
                    onChange={(v) => {
                      const mib = typeof v === 'number' && Number.isFinite(v) ? Math.max(0, v) : 0;
                      setValue(
                        'streamSettings.qfastv2Settings.connReceiveWindow',
                        mib > 0 ? mib * MIB : undefined,
                      );
                    }}
                  />
                </Form.Item>

                {side === 'inbound' && (
                  <>
                    <FormField
                      name={[...QS, 'maxIncomingStreams']}
                      label={t('pages.inbounds.form.qfastv2.maxIncomingStreams')}
                    >
                      <InputNumber
                        min={0}
                        max={65536}
                        placeholder="2048"
                        style={{ width: '100%' }}
                      />
                    </FormField>

                    <FormField
                      name={[...QS, 'strictAntiAmplification']}
                      label={t('pages.inbounds.form.qfastv2.strictAntiAmplification')}
                      valueProp="checked"
                    >
                      <Switch />
                    </FormField>
                  </>
                )}
              </>
            ),
          },
        ]}
      />
    </>
  );
}
