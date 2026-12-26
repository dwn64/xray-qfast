import { useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { AutoComplete, Button, Col, Form, Input, Modal, Radio, Row, Select } from 'antd';
import { UploadOutlined } from '@ant-design/icons';

import {
  NftForwardBackupSchema,
  NftForwardRuleSchema,
  type NftForwardConfig,
  type NftForwardRule,
} from '@/schemas/nftForward';

export interface NftQuickAddModalProps {
  open: boolean;
  groups: string[];
  saving: boolean;
  onCancel: () => void;
  onSubmit: (body: { text: string; groupName: string; snatMode: string }) => Promise<boolean>;
}

export function NftQuickAddModal({
  open,
  groups,
  saving,
  onCancel,
  onSubmit,
}: NftQuickAddModalProps) {
  const { t } = useTranslation();
  const uid = useId();
  const [text, setText] = useState('');
  const [groupName, setGroupName] = useState('');
  const [snatMode, setSnatMode] = useState('masquerade');

  async function handleOk() {
    if (!text.trim()) return;
    const ok = await onSubmit({ text, groupName: groupName.trim(), snatMode });
    if (ok) {
      setText('');
      onCancel();
    }
  }

  return (
    <Modal
      open={open}
      title={t('pages.nftForward.quickAddModal.title')}
      width={680}
      okText={t('create')}
      cancelText={t('cancel')}
      confirmLoading={saving}
      onCancel={onCancel}
      onOk={() => void handleOk()}
      destroyOnHidden
    >
      <Form layout="vertical">
        <Row gutter={12}>
          <Col xs={24} sm={12}>
            <Form.Item label={t('pages.nftForward.form.groupName')} htmlFor={`${uid}-quick-group`}>
              <AutoComplete
                id={`${uid}-quick-group`}
                value={groupName}
                onChange={setGroupName}
                options={groups.map((g) => ({ value: g }))}
                placeholder={t('pages.nftForward.form.groupPlaceholder')}
              />
            </Form.Item>
          </Col>
          <Col xs={24} sm={12}>
            <Form.Item label={t('pages.nftForward.form.snatMode')} htmlFor={`${uid}-quick-snat`}>
              <Select
                id={`${uid}-quick-snat`}
                value={snatMode}
                onChange={setSnatMode}
                options={[
                  { value: 'masquerade', label: t('pages.nftForward.snatModes.masquerade') },
                  { value: 'none', label: t('pages.nftForward.snatModes.none') },
                ]}
              />
            </Form.Item>
          </Col>
        </Row>
        <Form.Item
          label={t('pages.nftForward.quickAddModal.hint')}
          htmlFor={`${uid}-quick-lines`}
          required
        >
          <Input.TextArea
            id={`${uid}-quick-lines`}
            rows={8}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={t('pages.nftForward.quickAddModal.placeholder')}
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
          />
        </Form.Item>
      </Form>
    </Modal>
  );
}

export interface NftImportModalProps {
  open: boolean;
  saving: boolean;
  onCancel: () => void;
  onSubmit: (body: {
    mode: 'merge' | 'replace';
    config?: NftForwardConfig;
    rules: NftForwardRule[];
  }) => Promise<boolean>;
  onParseError: (msg: string) => void;
}

export function NftImportModal({
  open,
  saving,
  onCancel,
  onSubmit,
  onParseError,
}: NftImportModalProps) {
  const { t } = useTranslation();
  const uid = useId();
  const fileRef = useRef<HTMLInputElement>(null);
  const [mode, setMode] = useState<'merge' | 'replace'>('merge');
  const [rawJson, setRawJson] = useState('');

  async function handleOk() {
    if (!rawJson.trim()) return;
    try {
      const parsed: unknown = JSON.parse(rawJson);
      const fullRes = NftForwardBackupSchema.safeParse(parsed);
      if (fullRes.success) {
        const ok = await onSubmit({
          mode,
          config: mode === 'replace' ? fullRes.data.config : undefined,
          rules: fullRes.data.rules,
        });
        if (ok) {
          setRawJson('');
          onCancel();
        }
        return;
      }
      if (Array.isArray(parsed)) {
        const rules = parsed
          .map((item) => NftForwardRuleSchema.safeParse(item))
          .filter((r) => r.success)
          .map((r) => r.data);
        if (rules.length > 0) {
          const ok = await onSubmit({ mode, rules });
          if (ok) {
            setRawJson('');
            onCancel();
          }
          return;
        }
      }
      onParseError(t('pages.nftForward.validation.invalidJson'));
    } catch {
      onParseError(t('pages.nftForward.validation.invalidJson'));
    }
  }

  return (
    <Modal
      open={open}
      title={t('pages.nftForward.importModal.title')}
      width={640}
      okText={t('confirm')}
      cancelText={t('cancel')}
      confirmLoading={saving}
      onCancel={onCancel}
      onOk={() => void handleOk()}
      destroyOnHidden
    >
      <Form layout="vertical">
        <Form.Item label={t('pages.nftForward.importModal.mode')}>
          <Radio.Group
            value={mode}
            onChange={(e) => setMode(e.target.value as 'merge' | 'replace')}
            options={[
              { value: 'merge', label: t('pages.nftForward.importModal.modeMerge') },
              { value: 'replace', label: t('pages.nftForward.importModal.modeReplace') },
            ]}
          />
        </Form.Item>
        <Form.Item
          label={t('pages.nftForward.importModal.selectFile')}
          htmlFor={`${uid}-import-json`}
        >
          <div style={{ marginBottom: 8 }}>
            <input
              ref={fileRef}
              type="file"
              accept=".json,application/json"
              hidden
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                void file.text().then((txt) => setRawJson(txt));
                e.target.value = '';
              }}
            />
            <Button
              htmlType="button"
              icon={<UploadOutlined aria-hidden />}
              onClick={() => fileRef.current?.click()}
            >
              {t('pages.nftForward.importModal.loadFile')}
            </Button>
          </div>
          <Input.TextArea
            id={`${uid}-import-json`}
            rows={8}
            value={rawJson}
            onChange={(e) => setRawJson(e.target.value)}
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
          />
        </Form.Item>
      </Form>
    </Modal>
  );
}
