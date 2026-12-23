import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, Collapse, Form, Input, InputNumber, Space, Switch } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { useFormContext, useWatch } from 'react-hook-form';

import { NativeSelect } from '@/components/form/NativeSelect';
import { FormField, rhfZodValidate } from '@/components/form/rhf';
import {
  QFAST_BBR_PROFILES,
  QFAST_CIPHERS,
  QFAST_PRIORITIES,
  QFastFECSettingsSchema,
  QFastStreamSettingsSchema,
} from '@/schemas/protocols/stream/qfast';
import { RandomUtil } from '@/utils';

const QS = ['streamSettings', 'qfastSettings'] as const;
const FEC = ['streamSettings', 'qfastSettings', 'fec'] as const;
const MIB = 1048576;

export function QFastSettingsFields() {
  const { t } = useTranslation();
  const uid = useId();
  const { setValue } = useFormContext();
  return (
    <Form.Item htmlFor={`${uid}-psk`} label={t('pages.inbounds.form.qfast.psk')}>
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

export default function QFastStreamFields({
  side = 'inbound',
}: {
  side?: 'inbound' | 'outbound';
} = {}) {
  const { t } = useTranslation();
  const uid = useId();
  const { control, setValue } = useFormContext();

  const congestion = (useWatch({ control, name: 'streamSettings.qfastSettings.congestion' }) ??
    '') as string;
  const fecMode = (useWatch({ control, name: 'streamSettings.qfastSettings.fec.mode' }) ??
    '') as string;
  const firstPktDup = useWatch({
    control,
    name: 'streamSettings.qfastSettings.fec.firstPktDup',
  }) as boolean | undefined;
  const streamWinBytes = useWatch({
    control,
    name: 'streamSettings.qfastSettings.streamReceiveWindow',
  }) as number | undefined;
  const connWinBytes = useWatch({
    control,
    name: 'streamSettings.qfastSettings.connReceiveWindow',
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
        label={t('pages.inbounds.form.qfast.cipher')}
        tooltip={t('pages.inbounds.form.qfast.cipherHelp')}
      >
        <NativeSelect options={QFAST_CIPHERS.map((c) => ({ value: c, label: c }))} />
      </FormField>

      <FormField
        name={[...QS, 'priority']}
        label={t('pages.inbounds.form.qfast.priority')}
        tooltip={t('pages.inbounds.form.qfast.priorityHelp')}
      >
        <NativeSelect
          options={[
            ...QFAST_PRIORITIES.map((p) => ({
              value: p,
              label: t(`pages.inbounds.form.qfast.priorityOptions.${p}`),
            })),
          ]}
        />
      </FormField>

      <FormField
        name={[...QS, 'mtu']}
        label={t('pages.inbounds.info.mtu')}
        tooltip={t('pages.inbounds.form.qfast.mtuHelp')}
        transform={{ output: (v) => (v == null ? undefined : v) }}
        rules={{ validate: rhfZodValidate(QFastStreamSettingsSchema.shape.mtu) }}
      >
        <InputNumber min={0} max={1500} placeholder="0 (1280)" style={{ width: '100%' }} />
      </FormField>

      <Collapse
        ghost
        items={[
          {
            key: 'advanced',
            label: t('pages.inbounds.form.qfast.advancedTuning'),
            children: (
              <>
                <FormField
                  name={[...QS, 'congestion']}
                  label={t('pages.inbounds.form.qfast.congestion')}
                >
                  <NativeSelect
                    options={[
                      { value: '', label: t('pages.inbounds.form.qfast.followPriority') },
                      { value: 'auto', label: 'auto (zero-retx)' },
                      { value: 'auto-bandwidth', label: 'auto-bandwidth' },
                      { value: 'brutal', label: 'brutal' },
                      { value: 'bbr', label: 'bbr' },
                      { value: 'reno', label: 'reno' },
                    ]}
                  />
                </FormField>

                {congestion === 'bbr' && (
                  <FormField
                    name={[...QS, 'bbrProfile']}
                    label={t('pages.inbounds.form.qfast.bbrProfile')}
                  >
                    <NativeSelect
                      options={QFAST_BBR_PROFILES.filter(Boolean).map((p) => ({
                        value: p,
                        label: p,
                      }))}
                    />
                  </FormField>
                )}

                <FormField name={[...QS, 'upMbps']} label={t('pages.inbounds.form.qfast.upMbps')}>
                  <InputNumber min={0} placeholder="0" style={{ width: '100%' }} />
                </FormField>

                <FormField
                  name={[...QS, 'downMbps']}
                  label={t('pages.inbounds.form.qfast.downMbps')}
                >
                  <InputNumber min={0} placeholder="0" style={{ width: '100%' }} />
                </FormField>

                {congestion === 'brutal' && (
                  <FormField
                    name={[...QS, 'brutalLossComp']}
                    label={t('pages.inbounds.form.qfast.brutalLossComp')}
                    valueProp="checked"
                  >
                    <Switch />
                  </FormField>
                )}

                <FormField name={[...FEC, 'mode']} label={t('pages.inbounds.form.qfast.fecMode')}>
                  <NativeSelect
                    options={[
                      { value: '', label: t('pages.inbounds.form.qfast.followPriority') },
                      { value: 'auto', label: 'auto' },
                      { value: 'fixed', label: 'fixed' },
                      { value: 'off', label: 'off' },
                    ]}
                  />
                </FormField>

                {fecMode !== 'fixed' && fecMode !== 'off' && (
                  <>
                    <FormField
                      name={[...FEC, 'profile']}
                      label={t('pages.inbounds.form.qfast.fecProfile')}
                    >
                      <NativeSelect
                        options={[
                          { value: '', label: t('pages.inbounds.form.qfast.followPriority') },
                          { value: 'zero-retx', label: 'zero-retx' },
                          { value: 'bandwidth', label: 'bandwidth' },
                          { value: 'balanced', label: 'balanced' },
                          { value: 'extreme', label: 'extreme' },
                        ]}
                      />
                    </FormField>
                    <FormField
                      name={[...FEC, 'maxOverhead']}
                      label={t('pages.inbounds.form.qfast.fecMaxOverhead')}
                    >
                      <InputNumber min={0} max={100} placeholder="0" style={{ width: '100%' }} />
                    </FormField>
                  </>
                )}

                {fecMode === 'fixed' && (
                  <>
                    <FormField
                      name={[...FEC, 'dataShards']}
                      label={t('pages.inbounds.form.qfast.fecDataShards')}
                    >
                      <InputNumber min={1} max={32} placeholder="8" style={{ width: '100%' }} />
                    </FormField>
                    <FormField
                      name={[...FEC, 'parityShards']}
                      label={t('pages.inbounds.form.qfast.fecParityShards')}
                    >
                      <InputNumber min={0} max={32} placeholder="2" style={{ width: '100%' }} />
                    </FormField>
                  </>
                )}

                {fecMode !== 'off' && (
                  <>
                    <FormField
                      name={[...FEC, 'flushMs']}
                      label={t('pages.inbounds.form.qfast.fecFlushMs')}
                    >
                      <InputNumber min={0} max={100} placeholder="0" style={{ width: '100%' }} />
                    </FormField>
                    <FormField
                      name={[...FEC, 'smallThreshold']}
                      label={t('pages.inbounds.form.qfast.fecSmallThreshold')}
                      transform={{ output: (v) => (v == null ? undefined : v) }}
                      rules={{
                        validate: rhfZodValidate(QFastFECSettingsSchema.shape.smallThreshold),
                      }}
                    >
                      <InputNumber min={0} max={600} placeholder="256" style={{ width: '100%' }} />
                    </FormField>
                    <Form.Item
                      htmlFor={`${uid}-firstPktDup`}
                      label={t('pages.inbounds.form.qfast.fecFirstPktDup')}
                    >
                      <Switch
                        id={`${uid}-firstPktDup`}
                        checked={firstPktDup !== false}
                        onChange={(checked) =>
                          setValue(
                            'streamSettings.qfastSettings.fec.firstPktDup',
                            checked ? undefined : false,
                          )
                        }
                      />
                    </Form.Item>
                  </>
                )}

                <FormField
                  name={[...QS, 'replayWindowSec']}
                  label={t('pages.inbounds.form.qfast.replayWindowSec')}
                >
                  <InputNumber min={0} max={86400} placeholder="300" style={{ width: '100%' }} />
                </FormField>

                <FormField
                  name={[...QS, 'keepAliveSec']}
                  label={t('pages.inbounds.form.qfast.keepAliveSec')}
                >
                  <InputNumber min={0} max={600} placeholder="10" style={{ width: '100%' }} />
                </FormField>

                <FormField
                  name={[...QS, 'idleTimeoutSec']}
                  label={t('pages.inbounds.form.qfast.idleTimeoutSec')}
                >
                  <InputNumber min={0} max={3600} placeholder="30" style={{ width: '100%' }} />
                </FormField>

                <FormField
                  name={[...QS, 'udpIdleTimeoutSec']}
                  label={t('pages.inbounds.form.qfast.udpIdleTimeoutSec')}
                >
                  <InputNumber min={0} max={3600} placeholder="60" style={{ width: '100%' }} />
                </FormField>

                <Form.Item
                  htmlFor={`${uid}-swin`}
                  label={t('pages.inbounds.form.qfast.streamReceiveWindowMiB')}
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
                        'streamSettings.qfastSettings.streamReceiveWindow',
                        mib > 0 ? mib * MIB : undefined,
                      );
                    }}
                  />
                </Form.Item>

                <Form.Item
                  htmlFor={`${uid}-cwin`}
                  label={t('pages.inbounds.form.qfast.connReceiveWindowMiB')}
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
                        'streamSettings.qfastSettings.connReceiveWindow',
                        mib > 0 ? mib * MIB : undefined,
                      );
                    }}
                  />
                </Form.Item>

                {side === 'inbound' && (
                  <>
                    <FormField
                      name={[...QS, 'maxIncomingStreams']}
                      label={t('pages.inbounds.form.qfast.maxIncomingStreams')}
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
                      label={t('pages.inbounds.form.qfast.strictAntiAmplification')}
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
