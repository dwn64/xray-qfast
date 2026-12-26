import { useEffect, useMemo } from 'react';
import { FormProvider, useForm, useWatch } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import {
  Button,
  Card,
  Col,
  Form,
  Input,
  InputNumber,
  Progress,
  Row,
  Select,
  Space,
  Switch,
  Tag,
} from 'antd';
import { SaveOutlined, ThunderboltOutlined } from '@ant-design/icons';

import { selectTagRender } from '@/components/form';
import { FormField, rhfZodValidate } from '@/components/form/rhf';
import {
  configToEngineFormValues,
  engineFormToConfigPayload,
  NftEngineFormSchema,
  type NftEngineFormValues,
  type NftForwardConfig,
  type NftForwardOverview,
} from '@/schemas/nftForward';

export interface NftEngineTabProps {
  overview: NftForwardOverview;
  savingConfig: boolean;
  applyingSysctl: boolean;
  onSaveConfig: (cfg: NftForwardConfig) => Promise<void>;
  onEnableSysctl: () => Promise<void>;
}

const IDENT_INPUT_PROPS = {
  autoComplete: 'off',
  autoCorrect: 'off',
  autoCapitalize: 'none',
  spellCheck: false,
} as const;

export default function NftEngineTab({
  overview,
  savingConfig,
  applyingSysctl,
  onSaveConfig,
  onEnableSysctl,
}: NftEngineTabProps) {
  const { t } = useTranslation();
  const { config, engine, interfaces } = overview;

  const form = useForm<NftEngineFormValues>({
    mode: 'onBlur',
    reValidateMode: 'onChange',
    defaultValues: configToEngineFormValues(config),
  });

  useEffect(() => {
    form.reset(configToEngineFormValues(config));
  }, [config, form]);

  const flowtableEnabled = useWatch({ control: form.control, name: 'flowtableEnabled' });

  const deviceOptions = useMemo(
    () => interfaces.map((iface) => ({ value: iface.name, label: iface.name })),
    [interfaces],
  );

  const conntrackPct =
    engine.sysctl.conntrackMax > 0
      ? Math.min(100, Math.round((engine.sysctl.conntrackCount / engine.sysctl.conntrackMax) * 100))
      : 0;

  const handleSubmit = form.handleSubmit(async (values) => {
    await onSaveConfig(engineFormToConfigPayload(values, config));
  });

  return (
    <FormProvider {...form}>
      <Form layout="vertical" onFinish={() => void handleSubmit()}>
        <Row gutter={[16, 16]}>
          <Col xs={24} lg={12}>
            <Card size="small" title={t('pages.nftForward.engineTab.kernelSection')}>
              <Row gutter={12}>
                <Col xs={12}>
                  <FormField
                    name="enabled"
                    label={t('pages.nftForward.engineTab.enabled')}
                    valueProp="checked"
                  >
                    <Switch />
                  </FormField>
                </Col>
                <Col xs={12}>
                  <FormField
                    name="nftTableName"
                    label={t('pages.nftForward.engineTab.nftTableName')}
                    required
                    rules={{ validate: rhfZodValidate(NftEngineFormSchema.shape.nftTableName) }}
                  >
                    <Input {...IDENT_INPUT_PROPS} />
                  </FormField>
                </Col>
              </Row>
              <Row gutter={12}>
                <Col xs={12}>
                  <FormField
                    name="autoApplyOnBoot"
                    label={t('pages.nftForward.engineTab.autoApplyOnBoot')}
                    valueProp="checked"
                  >
                    <Switch />
                  </FormField>
                </Col>
                <Col xs={12}>
                  <FormField
                    name="autoReconcile"
                    label={t('pages.nftForward.engineTab.autoReconcile')}
                    valueProp="checked"
                  >
                    <Switch />
                  </FormField>
                </Col>
                <Col xs={12}>
                  <FormField
                    name="autoSysctl"
                    label={t('pages.nftForward.engineTab.autoSysctl')}
                    valueProp="checked"
                  >
                    <Switch />
                  </FormField>
                </Col>
                <Col xs={12}>
                  <FormField
                    name="allowPanelPort"
                    label={t('pages.nftForward.engineTab.allowPanelPort', {
                      port: engine.panelPort,
                    })}
                    valueProp="checked"
                  >
                    <Switch />
                  </FormField>
                </Col>
              </Row>
            </Card>
          </Col>

          <Col xs={24} lg={12}>
            <Card
              size="small"
              title={t('pages.nftForward.engineTab.sysctlSection')}
              extra={
                <Button
                  htmlType="button"
                  size="small"
                  loading={applyingSysctl}
                  icon={<ThunderboltOutlined aria-hidden />}
                  onClick={() => void onEnableSysctl()}
                >
                  {t('pages.nftForward.actions.enableForwardSysctl')}
                </Button>
              }
            >
              <Space wrap style={{ marginBottom: 16 }}>
                <Tag color={engine.sysctl.ipv4Forward ? 'success' : 'warning'}>
                  IPv4 ip_forward: {engine.sysctl.ipv4Forward ? '1' : '0'}
                </Tag>
                <Tag color={engine.sysctl.ipv6Forward ? 'success' : 'default'}>
                  IPv6 forwarding: {engine.sysctl.ipv6Forward ? '1' : '0'}
                </Tag>
                {engine.sysctl.kernelRelease && <Tag>Kernel {engine.sysctl.kernelRelease}</Tag>}
              </Space>

              <div style={{ marginBottom: 16 }}>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    fontSize: 13,
                    marginBottom: 4,
                  }}
                >
                  <span>{t('pages.nftForward.engineTab.conntrackUsage')}</span>
                  <span>
                    {engine.sysctl.conntrackCount} / {engine.sysctl.conntrackMax || '—'}
                  </span>
                </div>
                <Progress percent={conntrackPct} size="small" />
              </div>

              <div style={{ fontWeight: 500, marginBottom: 8 }}>
                {t('pages.nftForward.engineTab.accelSection')}
              </div>
              <Row gutter={12}>
                <Col xs={12} sm={8}>
                  <FormField
                    name="globalMssClamp"
                    label={t('pages.nftForward.engineTab.globalMssClamp')}
                    valueProp="checked"
                  >
                    <Switch />
                  </FormField>
                </Col>
                <Col xs={12} sm={8}>
                  <FormField
                    name="acceptForward"
                    label={t('pages.nftForward.engineTab.acceptForward')}
                    valueProp="checked"
                  >
                    <Switch />
                  </FormField>
                </Col>
                <Col xs={12} sm={8}>
                  <FormField
                    name="flowtableEnabled"
                    label={t('pages.nftForward.engineTab.flowtableEnabled')}
                    valueProp="checked"
                  >
                    <Switch />
                  </FormField>
                </Col>
              </Row>

              {flowtableEnabled && (
                <FormField
                  name="flowtableDevices"
                  label={t('pages.nftForward.engineTab.flowtableDevices')}
                >
                  <Select
                    mode="multiple"
                    tagRender={selectTagRender}
                    options={deviceOptions}
                    allowClear
                  />
                </FormField>
              )}

              <Row gutter={12}>
                <Col xs={8}>
                  <FormField
                    name="ddnsIntervalSec"
                    label={t('pages.nftForward.engineTab.ddnsIntervalSec')}
                  >
                    <InputNumber min={15} max={86400} style={{ width: '100%' }} />
                  </FormField>
                </Col>
                <Col xs={8}>
                  <FormField
                    name="healthIntervalSec"
                    label={t('pages.nftForward.engineTab.healthIntervalSec')}
                  >
                    <InputNumber min={10} max={86400} style={{ width: '100%' }} />
                  </FormField>
                </Col>
                <Col xs={8}>
                  <FormField
                    name="healthTimeoutMs"
                    label={t('pages.nftForward.engineTab.healthTimeoutMs')}
                  >
                    <InputNumber min={500} max={30000} step={500} style={{ width: '100%' }} />
                  </FormField>
                </Col>
              </Row>
            </Card>
          </Col>

          <Col span={24}>
            <Card size="small" title={t('pages.nftForward.engineTab.aclSection')}>
              <Row gutter={16}>
                <Col xs={24} md={12}>
                  <FormField
                    name="globalAllowlist"
                    label={t('pages.nftForward.engineTab.globalAllowlist')}
                  >
                    <Input.TextArea
                      rows={4}
                      placeholder={t('pages.nftForward.form.cidrPlaceholder')}
                      {...IDENT_INPUT_PROPS}
                    />
                  </FormField>
                </Col>
                <Col xs={24} md={12}>
                  <FormField
                    name="globalBlocklist"
                    label={t('pages.nftForward.engineTab.globalBlocklist')}
                  >
                    <Input.TextArea
                      rows={4}
                      placeholder={t('pages.nftForward.form.cidrPlaceholder')}
                      {...IDENT_INPUT_PROPS}
                    />
                  </FormField>
                </Col>
              </Row>
              <Button
                type="primary"
                htmlType="submit"
                loading={savingConfig}
                icon={<SaveOutlined aria-hidden />}
              >
                {t('save')}
              </Button>
            </Card>
          </Col>
        </Row>
      </Form>
    </FormProvider>
  );
}
