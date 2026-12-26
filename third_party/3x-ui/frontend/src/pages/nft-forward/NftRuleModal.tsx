import { useEffect, useMemo, useState } from 'react';
import { FormProvider, useFieldArray, useForm, useWatch } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import dayjs from 'dayjs';
import {
  Alert,
  AutoComplete,
  Button,
  Col,
  DatePicker,
  Form,
  Input,
  InputNumber,
  Modal,
  Radio,
  Row,
  Select,
  Space,
  Switch,
  Tabs,
} from 'antd';
import { DeleteOutlined, PlusOutlined, ThunderboltOutlined } from '@ant-design/icons';

import { probeNftTarget } from '@/api/nftForward';
import { FormField, rhfZodValidate } from '@/components/form/rhf';
import {
  defaultRuleFormValues,
  formValuesToRulePayload,
  NftRuleFormSchema,
  ruleToFormValues,
  type NftForwardRule,
  type NftForwardRuleView,
  type NftHostInterface,
  type NftRuleFormValues,
} from '@/schemas/nftForward';

export interface NftRuleModalProps {
  open: boolean;
  editingRule: NftForwardRuleView | null;
  isClone: boolean;
  nextOrder: number;
  groups: string[];
  interfaces: NftHostInterface[];
  saving: boolean;
  onCancel: () => void;
  onSubmit: (payload: NftForwardRule, editingId: number | null) => Promise<boolean>;
}

const IDENT_INPUT_PROPS = {
  autoComplete: 'off',
  autoCorrect: 'off',
  autoCapitalize: 'none',
  spellCheck: false,
} as const;

export default function NftRuleModal({
  open,
  editingRule,
  isClone,
  nextOrder,
  groups,
  interfaces,
  saving,
  onCancel,
  onSubmit,
}: NftRuleModalProps) {
  const { t } = useTranslation();
  const [activeTab, setActiveTab] = useState('basic');
  const [probing, setProbing] = useState(false);
  const [probeFeedback, setProbeFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const sessionKey = `${open}-${editingRule?.id ?? 'new'}-${isClone}`;
  const [prevSessionKey, setPrevSessionKey] = useState(sessionKey);
  if (sessionKey !== prevSessionKey) {
    setPrevSessionKey(sessionKey);
    if (open) {
      setActiveTab('basic');
      setProbeFeedback(null);
    }
  }

  const form = useForm<NftRuleFormValues>({
    mode: 'onBlur',
    reValidateMode: 'onChange',
    defaultValues: defaultRuleFormValues(nextOrder),
  });

  const { fields, append, remove } = useFieldArray({
    control: form.control,
    name: 'targets',
  });

  useEffect(() => {
    if (!open) return;
    if (editingRule) {
      form.reset(ruleToFormValues(editingRule, isClone));
    } else {
      form.reset(defaultRuleFormValues(nextOrder));
    }
  }, [open, editingRule, isClone, nextOrder, form]);

  const mode = useWatch({ control: form.control, name: 'mode' });
  const snatMode = useWatch({ control: form.control, name: 'snatMode' });
  const trafficReset = useWatch({ control: form.control, name: 'trafficReset' });
  const targetAddr = useWatch({ control: form.control, name: 'targetAddr' });
  const targetPort = useWatch({ control: form.control, name: 'targetPort' });

  const groupOptions = useMemo(() => groups.map((g) => ({ value: g })), [groups]);

  const interfaceOptions = useMemo(
    () => [
      { value: '', label: t('pages.nftForward.form.allInterfaces') },
      ...interfaces.map((iface) => ({
        value: iface.name,
        label: iface.ipv4.length ? `${iface.name} (${iface.ipv4[0]})` : iface.name,
      })),
    ],
    [interfaces, t],
  );

  const localIpOptions = useMemo(() => {
    const opts: { value: string; label: string }[] = [];
    for (const iface of interfaces) {
      for (const ip of iface.ipv4) {
        opts.push({ value: ip, label: `${ip} (${iface.name})` });
      }
      for (const ip6 of iface.ipv6) {
        opts.push({ value: ip6, label: `${ip6} (${iface.name})` });
      }
    }
    return opts;
  }, [interfaces]);

  const ipv4SnatOptions = useMemo(
    () =>
      interfaces.flatMap((iface) =>
        iface.ipv4.map((ip) => ({ value: ip, label: `${ip} (${iface.name})` })),
      ),
    [interfaces],
  );

  const ipv6SnatOptions = useMemo(
    () =>
      interfaces.flatMap((iface) =>
        iface.ipv6.map((ip) => ({ value: ip, label: `${ip} (${iface.name})` })),
      ),
    [interfaces],
  );

  async function handleTestTarget(addr: string, port: number) {
    const cleanAddr = addr.trim();
    if (!cleanAddr) {
      form.setError('targetAddr', { message: 'pages.nftForward.validation.targetAddrRequired' });
      return;
    }
    setProbing(true);
    setProbeFeedback(null);
    try {
      const res = await probeNftTarget(cleanAddr, port);
      const obj = res.obj;
      if (res.success && obj?.reachable) {
        const resolved = obj.resolvedIpv4 || obj.resolvedIpv6 || cleanAddr;
        setProbeFeedback({
          ok: true,
          text: t('pages.nftForward.form.probeSuccess', {
            ms: obj.latencyMs,
            ip: resolved,
          }),
        });
      } else {
        setProbeFeedback({
          ok: false,
          text: t('pages.nftForward.form.probeFailed', {
            error: obj?.error || res.msg || t('fail'),
          }),
        });
      }
    } finally {
      setProbing(false);
    }
  }

  const submitForm = form.handleSubmit(async (values) => {
    if (values.mode === 'dnat' && !values.targetAddr.trim()) {
      setActiveTab('basic');
      form.setError('targetAddr', { message: 'pages.nftForward.validation.targetAddrRequired' });
      return;
    }
    if (values.mode === 'redirect' && (values.targetPort < 1 || values.targetPort > 65535)) {
      setActiveTab('basic');
      form.setError('targetPort', { message: 'pages.nftForward.validation.redirectPortInvalid' });
      return;
    }
    if (values.mode === 'load_balance') {
      const validTargets = values.targets.filter((item) => item.address.trim() !== '');
      if (validTargets.length === 0) {
        setActiveTab('basic');
        form.setError('targets.0.address', {
          message: 'pages.nftForward.validation.targetAddrRequired',
        });
        return;
      }
    }

    const editingId = editingRule && !isClone ? editingRule.id : null;
    const payload = formValuesToRulePayload(values, editingId ? editingRule : null);
    const ok = await onSubmit(payload, editingId);
    if (ok) onCancel();
  });

  const modalTitle =
    editingRule && !isClone
      ? t('pages.nftForward.actions.editRule')
      : editingRule && isClone
        ? t('pages.nftForward.actions.cloneRule')
        : t('pages.nftForward.actions.addRule');

  return (
    <Modal
      open={open}
      title={modalTitle}
      width={740}
      okText={editingRule && !isClone ? t('save') : t('create')}
      cancelText={t('cancel')}
      confirmLoading={saving}
      onCancel={onCancel}
      onOk={() => void submitForm()}
      destroyOnHidden
    >
      <FormProvider {...form}>
        <Form layout="vertical" onFinish={() => void submitForm()}>
          <Tabs
            activeKey={activeTab}
            onChange={setActiveTab}
            items={[
              {
                key: 'basic',
                label: t('pages.nftForward.form.tabBasic'),
                children: (
                  <>
                    <Row gutter={12}>
                      <Col xs={24} sm={12}>
                        <FormField
                          name="name"
                          label={t('pages.nftForward.form.name')}
                          required
                          rules={{ validate: rhfZodValidate(NftRuleFormSchema.shape.name) }}
                        >
                          <Input
                            placeholder={t('pages.nftForward.form.namePlaceholder')}
                            autoFocus
                          />
                        </FormField>
                      </Col>
                      <Col xs={16} sm={8}>
                        <FormField name="groupName" label={t('pages.nftForward.form.groupName')}>
                          <AutoComplete
                            options={groupOptions}
                            placeholder={t('pages.nftForward.form.groupPlaceholder')}
                          />
                        </FormField>
                      </Col>
                      <Col xs={8} sm={4}>
                        <FormField name="enabled" label={t('enable')} valueProp="checked">
                          <Switch />
                        </FormField>
                      </Col>
                    </Row>

                    <FormField name="mode" label={t('pages.nftForward.form.mode')}>
                      <Radio.Group
                        optionType="button"
                        buttonStyle="solid"
                        options={[
                          { value: 'dnat', label: t('pages.nftForward.modes.dnat') },
                          { value: 'redirect', label: t('pages.nftForward.modes.redirect') },
                          {
                            value: 'load_balance',
                            label: t('pages.nftForward.modes.load_balance'),
                          },
                        ]}
                      />
                    </FormField>

                    <Row gutter={12}>
                      <Col xs={24} sm={12}>
                        <FormField name="protocol" label={t('pages.nftForward.form.protocol')}>
                          <Radio.Group
                            options={[
                              { value: 'both', label: t('pages.nftForward.form.protocolBoth') },
                              { value: 'tcp', label: 'TCP' },
                              { value: 'udp', label: 'UDP' },
                            ]}
                          />
                        </FormField>
                      </Col>
                      <Col xs={24} sm={12}>
                        <FormField
                          name="addressFamily"
                          label={t('pages.nftForward.form.addressFamily')}
                        >
                          <Select
                            options={[
                              { value: 'auto', label: t('pages.nftForward.form.familyAuto') },
                              { value: 'ipv4', label: 'IPv4' },
                              { value: 'ipv6', label: 'IPv6' },
                              { value: 'dual', label: t('pages.nftForward.form.familyDual') },
                            ]}
                          />
                        </FormField>
                      </Col>
                    </Row>

                    <Row gutter={12}>
                      <Col xs={24} sm={10}>
                        <FormField
                          name="listenPort"
                          label={t('pages.nftForward.form.listenPort')}
                          extra={t('pages.nftForward.form.listenPortHint')}
                          required
                          rules={{ validate: rhfZodValidate(NftRuleFormSchema.shape.listenPort) }}
                        >
                          <Input placeholder="10001" {...IDENT_INPUT_PROPS} />
                        </FormField>
                      </Col>
                      <Col xs={12} sm={7}>
                        <FormField
                          name="listenInterface"
                          label={t('pages.nftForward.form.listenInterface')}
                        >
                          <Select showSearch allowClear options={interfaceOptions} />
                        </FormField>
                      </Col>
                      <Col xs={12} sm={7}>
                        <FormField name="listenAddr" label={t('pages.nftForward.form.listenAddr')}>
                          <AutoComplete
                            options={localIpOptions}
                            placeholder={t('pages.nftForward.form.allLocalIps')}
                            allowClear
                          />
                        </FormField>
                      </Col>
                    </Row>

                    {mode === 'dnat' && (
                      <>
                        <Row gutter={12} align="top">
                          <Col xs={24} sm={11}>
                            <FormField
                              name="targetAddr"
                              label={t('pages.nftForward.form.targetAddr')}
                              required
                            >
                              <Input
                                placeholder={t('pages.nftForward.form.targetAddrPlaceholder')}
                                {...IDENT_INPUT_PROPS}
                              />
                            </FormField>
                          </Col>
                          <Col xs={12} sm={5}>
                            <FormField
                              name="targetPort"
                              label={t('pages.nftForward.form.targetPort')}
                              tooltip={t('pages.nftForward.form.targetPortHint')}
                              rules={{
                                validate: rhfZodValidate(NftRuleFormSchema.shape.targetPort),
                              }}
                            >
                              <InputNumber min={0} max={65535} style={{ width: '100%' }} />
                            </FormField>
                          </Col>
                          <Col xs={12} sm={5}>
                            <FormField
                              name="targetPortEnd"
                              label={t('pages.nftForward.form.targetPortEnd')}
                            >
                              <InputNumber min={0} max={65535} style={{ width: '100%' }} />
                            </FormField>
                          </Col>
                          <Col xs={24} sm={3} style={{ paddingTop: 30 }}>
                            <Button
                              htmlType="button"
                              block
                              loading={probing}
                              icon={<ThunderboltOutlined aria-hidden />}
                              aria-label={t('pages.nftForward.actions.probeNow')}
                              title={t('pages.nftForward.actions.probeNow')}
                              onClick={() => void handleTestTarget(targetAddr, targetPort)}
                            />
                          </Col>
                        </Row>
                      </>
                    )}

                    {mode === 'redirect' && (
                      <Row gutter={12} align="top">
                        <Col xs={18} sm={12}>
                          <FormField
                            name="targetPort"
                            label={t('pages.nftForward.form.localRedirectPort')}
                            required
                            rules={{
                              validate: rhfZodValidate(NftRuleFormSchema.shape.targetPort),
                            }}
                          >
                            <InputNumber min={1} max={65535} style={{ width: '100%' }} />
                          </FormField>
                        </Col>
                        <Col xs={6} sm={6} style={{ paddingTop: 30 }}>
                          <Button
                            htmlType="button"
                            loading={probing}
                            icon={<ThunderboltOutlined aria-hidden />}
                            onClick={() => void handleTestTarget('127.0.0.1', targetPort)}
                          >
                            {t('pages.nftForward.actions.probeNow')}
                          </Button>
                        </Col>
                      </Row>
                    )}

                    {mode === 'load_balance' && (
                      <>
                        <FormField name="lbStrategy" label={t('pages.nftForward.form.lbStrategy')}>
                          <Select
                            options={[
                              {
                                value: 'round_robin',
                                label: t('pages.nftForward.lbStrategies.round_robin'),
                              },
                              {
                                value: 'source_hash',
                                label: t('pages.nftForward.lbStrategies.source_hash'),
                              },
                              {
                                value: 'random',
                                label: t('pages.nftForward.lbStrategies.random'),
                              },
                              {
                                value: 'failover',
                                label: t('pages.nftForward.lbStrategies.failover'),
                              },
                            ]}
                          />
                        </FormField>

                        <div style={{ marginBottom: 8, fontWeight: 500 }}>
                          {t('pages.nftForward.form.lbTargets')}
                        </div>
                        {fields.map((fld, idx) => (
                          <Row key={fld.id} gutter={8} align="middle" style={{ marginBottom: 8 }}>
                            <Col xs={24} sm={9}>
                              <FormField name={`targets.${idx}.address`} noStyle>
                                <Input
                                  placeholder={t('pages.nftForward.form.targetAddrPlaceholder')}
                                  aria-label={`${t('pages.nftForward.form.targetAddr')} ${idx + 1}`}
                                  {...IDENT_INPUT_PROPS}
                                />
                              </FormField>
                            </Col>
                            <Col xs={8} sm={4}>
                              <FormField name={`targets.${idx}.port`} noStyle>
                                <InputNumber
                                  min={1}
                                  max={65535}
                                  style={{ width: '100%' }}
                                  aria-label={`${t('pages.nftForward.form.targetPort')} ${idx + 1}`}
                                />
                              </FormField>
                            </Col>
                            <Col xs={6} sm={4}>
                              <FormField name={`targets.${idx}.weight`} noStyle>
                                <InputNumber
                                  min={1}
                                  max={64}
                                  prefix="W:"
                                  style={{ width: '100%' }}
                                  aria-label={`${t('pages.nftForward.form.weight')} ${idx + 1}`}
                                />
                              </FormField>
                            </Col>
                            <Col xs={6} sm={4}>
                              <Space size={4}>
                                <FormField
                                  name={`targets.${idx}.backup`}
                                  valueProp="checked"
                                  noStyle
                                >
                                  <Switch
                                    size="small"
                                    aria-label={`${t('pages.nftForward.form.standby')} ${idx + 1}`}
                                    checkedChildren={t('pages.nftForward.form.standby')}
                                    unCheckedChildren="P"
                                  />
                                </FormField>
                              </Space>
                            </Col>
                            <Col xs={4} sm={3}>
                              <Space size={4}>
                                <Button
                                  htmlType="button"
                                  size="small"
                                  icon={<ThunderboltOutlined aria-hidden />}
                                  aria-label={t('pages.nftForward.actions.probeNow')}
                                  onClick={() => {
                                    const row = form.getValues(`targets.${idx}`);
                                    void handleTestTarget(row.address, row.port);
                                  }}
                                />
                                {fields.length > 1 && (
                                  <Button
                                    htmlType="button"
                                    size="small"
                                    danger
                                    icon={<DeleteOutlined aria-hidden />}
                                    aria-label={t('remove')}
                                    onClick={() => remove(idx)}
                                  />
                                )}
                              </Space>
                            </Col>
                          </Row>
                        ))}
                        <Button
                          htmlType="button"
                          type="dashed"
                          icon={<PlusOutlined aria-hidden />}
                          onClick={() =>
                            append({
                              address: '',
                              port: 443,
                              weight: 1,
                              backup: false,
                              enabled: true,
                            })
                          }
                          style={{ marginBottom: 12 }}
                        >
                          {t('pages.nftForward.form.addBackend')}
                        </Button>
                      </>
                    )}

                    {probeFeedback && (
                      <Alert
                        type={probeFeedback.ok ? 'success' : 'warning'}
                        showIcon
                        title={probeFeedback.text}
                        style={{ marginTop: 4 }}
                      />
                    )}
                  </>
                ),
              },
              {
                key: 'nat',
                label: t('pages.nftForward.form.tabNat'),
                children: (
                  <>
                    {mode !== 'redirect' && (
                      <>
                        <Row gutter={12}>
                          <Col xs={24} sm={14}>
                            <FormField name="snatMode" label={t('pages.nftForward.form.snatMode')}>
                              <Select
                                options={[
                                  {
                                    value: 'masquerade',
                                    label: t('pages.nftForward.snatModes.masquerade'),
                                  },
                                  { value: 'snat', label: t('pages.nftForward.snatModes.snat') },
                                  { value: 'none', label: t('pages.nftForward.snatModes.none') },
                                ]}
                              />
                            </FormField>
                          </Col>
                          <Col xs={24} sm={10}>
                            <FormField
                              name="outInterface"
                              label={t('pages.nftForward.form.outInterface')}
                            >
                              <Select showSearch allowClear options={interfaceOptions} />
                            </FormField>
                          </Col>
                        </Row>

                        {snatMode === 'snat' && (
                          <Row gutter={12}>
                            <Col xs={24} sm={12}>
                              <FormField
                                name="snatAddr"
                                label={t('pages.nftForward.form.snatAddr')}
                              >
                                <AutoComplete
                                  options={ipv4SnatOptions}
                                  placeholder="198.51.100.10"
                                  allowClear
                                />
                              </FormField>
                            </Col>
                            <Col xs={24} sm={12}>
                              <FormField
                                name="snatAddrV6"
                                label={t('pages.nftForward.form.snatAddrV6')}
                              >
                                <AutoComplete
                                  options={ipv6SnatOptions}
                                  placeholder="2001:db8::10"
                                  allowClear
                                />
                              </FormField>
                            </Col>
                          </Row>
                        )}
                      </>
                    )}

                    <Row gutter={12}>
                      <Col xs={12} sm={8}>
                        <FormField
                          name="mssClamp"
                          label={t('pages.nftForward.form.mssClamp')}
                          valueProp="checked"
                        >
                          <Switch />
                        </FormField>
                      </Col>
                      <Col xs={12} sm={8}>
                        <FormField
                          name="hairpinNat"
                          label={t('pages.nftForward.form.hairpinNat')}
                          valueProp="checked"
                        >
                          <Switch />
                        </FormField>
                      </Col>
                      <Col xs={12} sm={8}>
                        <FormField
                          name="healthCheckEnabled"
                          label={t('pages.nftForward.form.healthCheckEnabled')}
                          valueProp="checked"
                        >
                          <Switch />
                        </FormField>
                      </Col>
                    </Row>

                    <Row gutter={12}>
                      <Col xs={24} sm={12}>
                        <FormField name="dscp" label={t('pages.nftForward.form.dscp')}>
                          <Select
                            options={[
                              { value: 0, label: '0 — Default (Best Effort)' },
                              { value: 46, label: '46 — EF (Expedited Low-Latency)' },
                              { value: 34, label: '34 — AF41 (Multimedia / Gaming)' },
                              { value: 32, label: '32 — CS4 (Real-Time Interactive)' },
                              { value: 26, label: '26 — AF31 (Low-Drop Streaming)' },
                              { value: 16, label: '16 — CS2 (Operations / Priority)' },
                            ]}
                          />
                        </FormField>
                      </Col>
                      <Col xs={24} sm={12}>
                        <FormField name="note" label={t('pages.nftForward.form.note')}>
                          <Input />
                        </FormField>
                      </Col>
                    </Row>
                  </>
                ),
              },
              {
                key: 'limits',
                label: t('pages.nftForward.form.tabLimits'),
                children: (
                  <>
                    <Row gutter={12}>
                      <Col xs={12} sm={8}>
                        <FormField name="quotaGB" label={t('pages.nftForward.form.quotaGB')}>
                          <InputNumber min={0} step={1} style={{ width: '100%' }} />
                        </FormField>
                      </Col>
                      <Col xs={12} sm={8}>
                        <FormField
                          name="quotaDirection"
                          label={t('pages.nftForward.form.quotaDirection')}
                        >
                          <Radio.Group
                            options={[
                              { value: 'both', label: t('pages.nftForward.form.quotaBoth') },
                              { value: 'down', label: t('pages.nftForward.form.quotaDown') },
                              { value: 'up', label: t('pages.nftForward.form.quotaUp') },
                            ]}
                          />
                        </FormField>
                      </Col>
                      <Col xs={24} sm={8}>
                        <FormField
                          name="expiryTime"
                          label={t('pages.nftForward.form.expiryTime')}
                          transform={{
                            input: (ms) => (typeof ms === 'number' && ms > 0 ? dayjs(ms) : null),
                            output: (d) =>
                              d && typeof (d as dayjs.Dayjs).valueOf === 'function'
                                ? (d as dayjs.Dayjs).valueOf()
                                : 0,
                          }}
                        >
                          <DatePicker showTime style={{ width: '100%' }} />
                        </FormField>
                      </Col>
                    </Row>

                    <Row gutter={12}>
                      <Col xs={12} sm={8}>
                        <FormField
                          name="trafficReset"
                          label={t('pages.nftForward.form.trafficReset')}
                        >
                          <Select
                            options={[
                              { value: 'never', label: t('pages.nftForward.form.resetNever') },
                              { value: 'daily', label: t('pages.nftForward.form.resetDaily') },
                              { value: 'weekly', label: t('pages.nftForward.form.resetWeekly') },
                              { value: 'monthly', label: t('pages.nftForward.form.resetMonthly') },
                            ]}
                          />
                        </FormField>
                      </Col>
                      {trafficReset === 'monthly' && (
                        <Col xs={12} sm={8}>
                          <FormField
                            name="trafficResetDay"
                            label={t('pages.nftForward.form.trafficResetDay')}
                          >
                            <InputNumber min={1} max={31} style={{ width: '100%' }} />
                          </FormField>
                        </Col>
                      )}
                      <Col xs={12} sm={8}>
                        <FormField name="maxConn" label={t('pages.nftForward.form.maxConn')}>
                          <InputNumber min={0} step={50} style={{ width: '100%' }} />
                        </FormField>
                      </Col>
                    </Row>

                    <Row gutter={12}>
                      <Col xs={12} sm={12}>
                        <FormField name="upRateMBps" label={t('pages.nftForward.form.upRateMBps')}>
                          <InputNumber min={0} step={1} style={{ width: '100%' }} />
                        </FormField>
                      </Col>
                      <Col xs={12} sm={12}>
                        <FormField
                          name="downRateMBps"
                          label={t('pages.nftForward.form.downRateMBps')}
                        >
                          <InputNumber min={0} step={1} style={{ width: '100%' }} />
                        </FormField>
                      </Col>
                    </Row>

                    <Row gutter={12}>
                      <Col xs={24} sm={12}>
                        <FormField
                          name="allowedSources"
                          label={t('pages.nftForward.form.allowedSources')}
                        >
                          <Input.TextArea
                            rows={3}
                            placeholder={t('pages.nftForward.form.cidrPlaceholder')}
                            {...IDENT_INPUT_PROPS}
                          />
                        </FormField>
                      </Col>
                      <Col xs={24} sm={12}>
                        <FormField
                          name="blockedSources"
                          label={t('pages.nftForward.form.blockedSources')}
                        >
                          <Input.TextArea
                            rows={3}
                            placeholder={t('pages.nftForward.form.cidrPlaceholder')}
                            {...IDENT_INPUT_PROPS}
                          />
                        </FormField>
                      </Col>
                    </Row>
                  </>
                ),
              },
            ]}
          />
        </Form>
      </FormProvider>
    </Modal>
  );
}
